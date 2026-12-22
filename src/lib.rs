pub use buildc_plugin::message::{Map, Value};
pub use buildc_plugin::{Error, Filled, Runner, Ui};

use buildc_plugin::message::{Field, FieldKind};

use buildc_plugin::options;

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const SSH_KEY_SECRET: &str = "VM_SSH_KEY";

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SecureBoot {
    Off,
    Microsoft,
    Setup,
}

#[derive(Debug, PartialEq)]
pub enum DiskKind {
    Qcow2,
    Raw,
    Iso,
}

#[derive(Debug, PartialEq)]
enum Password {
    Hashed(String),
    Plain(String),
}

#[derive(Debug, PartialEq)]
pub struct Settings {
    pub image: String,
    pub ram: String,
    pub secureboot: SecureBoot,
    pub tpm: bool,
    user: Option<Account>,
    password: Option<Password>,
    ssh_key: Option<String>,
}

impl Settings {
    pub fn read(map: &Map<String, Value>, ssh_key: Option<String>) -> Result<Self, String> {
        let text = |name: &str| options::text(map, name);
        let required = |name: &str| options::required(map, name);
        let secureboot = match text("secureboot")?.as_deref() {
            None | Some("off") => SecureBoot::Off,
            Some("microsoft") => SecureBoot::Microsoft,
            Some("setup") => SecureBoot::Setup,
            Some(_) => return Err("--secureboot takes off, microsoft or setup".into()),
        };
        let tpm = options::flag(map, "tpm")?.unwrap_or(false);
        Ok(Self {
            image: required("image")?,
            ram: required("ram")?,
            secureboot,
            tpm,
            user: text("temp-user")?.map(Account::parse).transpose()?,
            password: text("temp-pass")?.map(|password| match is_crypt_hash(&password) {
                true => Password::Hashed(password),
                false => Password::Plain(password),
            }),
            ssh_key: ssh_key.filter(|key| !key.is_empty()),
        })
    }

    pub fn disk_kind(&self) -> Option<DiskKind> {
        match Path::new(&self.image).extension()?.to_str()? {
            "qcow2" => Some(DiskKind::Qcow2),
            "raw" => Some(DiskKind::Raw),
            "iso" => Some(DiskKind::Iso),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq)]
struct Account(String);

impl Account {
    fn parse(user: String) -> Result<Self, String> {
        let mut bytes = user.bytes();
        let first = bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_');
        let rest =
            bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        match first && rest && user.len() <= 31 {
            true => Ok(Self(user)),
            false => Err(format!("--temp-user {user} is no Linux account name. A Linux account name starts with a lower-case letter or _ and holds at most 31 lower-case letters, digits, _ or -")),
        }
    }
}

fn is_crypt_hash(password: &str) -> bool {
    password
        .strip_prefix('$')
        .and_then(|rest| rest.split_once('$'))
        .is_some_and(|(method, _)| {
            !method.is_empty()
                && method
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

fn password_hash(
    settings: &Settings,
    user: &str,
    runner: &Runner,
    ui: &mut Ui,
) -> Result<String, Error> {
    let password = match &settings.password {
        Some(Password::Hashed(hash)) => return Ok(hash.clone()),
        Some(Password::Plain(password)) => password.clone(),
        None => asked_password(user, ui)?,
    };
    let hash = runner.output(
        Command::new("openssl").args(["passwd", "-6", "-stdin"]),
        Some(&format!("{password}\n")),
    )?;
    Ok(hash.trim_end().to_string())
}

fn asked_password(user: &str, ui: &mut Ui) -> Result<String, Error> {
    if !ui.terminal() {
        return Err(Error::Failed(format!(
            "set --temp-pass because no terminal can ask for the password of {user}"
        )));
    }
    let filled = ui.form("password", "Temporary user", password_fields(user))?;
    typed_password(filled.get("password"))
}

fn password_fields(user: &str) -> Vec<Field> {
    let field = |id: &str, kind: FieldKind| Field {
        id: id.to_string(),
        label: id.to_string(),
        kind,
        about: None,
        optional: false,
    };
    vec![
        field(
            "user",
            FieldKind::Fixed {
                value: user.to_string(),
            },
        ),
        field("password", FieldKind::Secret { twice: true }),
    ]
}

fn typed_password(password: Option<&Filled>) -> Result<String, Error> {
    match password {
        Some(Filled::Text(password)) if !password.is_empty() => Ok(password.clone()),
        Some(Filled::Text(_)) => Err(Error::Failed("the password is empty".into())),
        _ => Err(Error::Failed("buildc returned no password".into())),
    }
}

pub fn credentials(
    settings: &Settings,
    runner: &Runner,
    ui: &mut Ui,
) -> Result<Vec<(String, String)>, Error> {
    let mut credentials = Vec::new();
    if let Some(Account(user)) = &settings.user {
        let hash = password_hash(settings, user, runner, ui)?;
        credentials.push((
            "sysusers.extra".to_string(),
            format!("u {user} - \"VM user\" /var/home/{user} /bin/bash"),
        ));
        // systemd-sysusers creates no home directory.
        credentials.push((
            "tmpfiles.extra".to_string(),
            format!("d /var/home/{user} 0700 {user} {user} -"),
        ));
        credentials.push((format!("passwd.hashed-password.{user}"), hash));
    }
    if let Some(key) = &settings.ssh_key {
        credentials.push(("ssh.authorized_keys.root".to_string(), key.clone()));
    }
    Ok(credentials)
}

pub fn announce_ssh(settings: &Settings, ui: &mut Ui) -> Result<(), Error> {
    if settings.ssh_key.is_none() {
        return Ok(());
    }
    let port = std::env::var("PORT_2222")
        .map_err(|_| "buildc set no PORT_2222 for the SSH port".to_string())?;
    ui.note(&format!("ssh -p {port} root@localhost"))
}

#[derive(Clone)]
pub struct State {
    dir: PathBuf,
}

impl State {
    fn new() -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!("buildc-vm-{}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|err| format!("could not create {}: {err}", dir.display()))?;
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn write(&self, name: &str, content: &str) -> Result<PathBuf, String> {
        let path = self.dir.join(name);
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut file| file.write_all(content.as_bytes()))
            .map_err(|err| format!("could not write {}: {err}", path.display()))?;
        Ok(path)
    }

    fn remove(&self) {
        match fs::remove_dir_all(&self.dir) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                eprintln!("vm: could not remove {}: {err}", self.dir.display());
            }
            _ => {}
        }
    }
}

pub fn main(
    boot: impl FnOnce(&Settings, &State, &Runner, &mut Ui) -> Result<(), Error>,
) -> ExitCode {
    let mut ui = match Ui::connect() {
        Ok(ui) => ui,
        Err(err) => {
            eprintln!("vm: {err}");
            return ExitCode::FAILURE;
        }
    };
    let prepared = Settings::read(ui.options(), std::env::var(SSH_KEY_SECRET).ok())
        .and_then(|settings| Ok((settings, State::new()?)));
    let (settings, state) = match prepared {
        Ok(prepared) => prepared,
        Err(err) => {
            eprintln!("vm: {err}");
            return ExitCode::FAILURE;
        }
    };
    let undo = state.clone();
    let runner = Runner::new(&ui, move || undo.remove());
    let booted = boot(&settings, &state, &runner, &mut ui);
    let removed = runner.step(|| {
        state.remove();
        Ok(())
    });
    runner.exit_code(booted.and(removed), "vm")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(pairs: &[(&str, Value)]) -> Result<Settings, String> {
        let options = pairs
            .iter()
            .map(|(name, value)| (name.to_string(), value.clone()))
            .collect();
        Settings::read(&options, None)
    }

    fn base() -> Vec<(&'static str, Value)> {
        vec![
            ("image", Value::from("out/web/disk.qcow2")),
            ("ram", Value::from("8G")),
        ]
    }

    #[test]
    fn an_empty_value_and_an_empty_key_read_as_absent() {
        let mut pairs = base();
        pairs.push(("temp-user", Value::from("")));
        let options = pairs
            .iter()
            .map(|(name, value)| (name.to_string(), value.clone()))
            .collect();
        let settings = Settings::read(&options, Some(String::new())).expect("valid");
        assert_eq!((settings.user, settings.ssh_key), (None, None));
    }

    #[test]
    fn an_absent_secure_boot_setting_boots_without_secure_boot() {
        assert_eq!(
            read(&base()).map(|settings| settings.secureboot),
            Ok(SecureBoot::Off)
        );
    }

    #[test]
    fn the_tpm_follows_the_bool_that_buildc_sends() {
        let mut pairs = base();
        pairs.push(("tpm", Value::Bool(true)));
        assert_eq!(read(&pairs).map(|settings| settings.tpm), Ok(true));
        pairs.pop();
        pairs.push(("tpm", Value::from("1")));
        assert!(read(&pairs).is_err());
    }

    #[test]
    fn a_crypt_hash_is_kept_as_a_hash_and_any_other_value_as_a_password() {
        let mut pairs = base();
        pairs.push(("temp-pass", Value::from("$6$salt$hash")));
        assert_eq!(
            read(&pairs).map(|settings| settings.password),
            Ok(Some(Password::Hashed("$6$salt$hash".into())))
        );
        pairs.pop();
        pairs.push(("temp-pass", Value::from("hunter2")));
        assert_eq!(
            read(&pairs).map(|settings| settings.password),
            Ok(Some(Password::Plain("hunter2".into())))
        );
    }

    #[test]
    fn a_temp_user_must_be_a_linux_account_name() {
        for wrong in ["Root", "1user", "a b", &"a".repeat(32)] {
            let mut pairs = base();
            pairs.push(("temp-user", Value::from(wrong)));
            assert!(read(&pairs).is_err(), "{wrong} passed");
        }
        assert!(Account::parse("ana-1_b".into()).is_ok());
        assert!(Account::parse(format!("_{}", "a".repeat(30))).is_ok());
    }

    #[test]
    fn a_crypt_hash_is_told_from_a_password() {
        assert!(is_crypt_hash("$6$salt$hash"));
        assert!(is_crypt_hash("$y$j9T$salt$hash"));
        for password in ["hunter2", "$$x", "$6", "$A$x"] {
            assert!(!is_crypt_hash(password), "{password} read as a hash");
        }
    }

    #[test]
    fn the_password_form_shows_the_user_and_asks_the_password_twice() {
        let fields = password_fields("x");
        assert_eq!(fields[0].kind, FieldKind::Fixed { value: "x".into() });
        assert_eq!(fields[1].kind, FieldKind::Secret { twice: true });
        assert_eq!(
            typed_password(Some(&Filled::Text("pw".into()))),
            Ok("pw".into())
        );
        assert!(typed_password(Some(&Filled::Text(String::new()))).is_err());
        assert!(typed_password(None).is_err());
    }

    #[test]
    fn the_state_folder_keeps_each_credential_to_the_plugin_program() {
        use std::os::unix::fs::PermissionsExt;
        let state = State::new().expect("the test creates the state folder");
        let file = state
            .write("credential-0", "secret")
            .expect("the test writes a credential");
        let mode = fs::metadata(&file)
            .expect("the credential exists")
            .permissions()
            .mode();
        assert_eq!(
            (fs::read_to_string(&file).ok(), mode & 0o777),
            (Some("secret".into()), 0o600)
        );
        state.remove();
        state.remove();
        assert!(!state.dir.exists());
    }

    #[test]
    fn the_disk_kind_follows_the_file_extension() {
        let mut pairs = base();
        assert_eq!(
            read(&pairs).expect("valid").disk_kind(),
            Some(DiskKind::Qcow2)
        );
        pairs[0] = ("image", Value::from("out/a,b/install.iso"));
        assert_eq!(
            read(&pairs).expect("valid").disk_kind(),
            Some(DiskKind::Iso)
        );
        pairs[0] = ("image", Value::from("out/web/disk.raw"));
        assert_eq!(
            read(&pairs).expect("valid").disk_kind(),
            Some(DiskKind::Raw)
        );
        pairs[0] = ("image", Value::from("out/web/disk.img"));
        assert_eq!(read(&pairs).expect("valid").disk_kind(), None);
    }
}
