//! File-backed pastes. All operations here run on blocking threads.

use std::fs;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use anyhow::ensure;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

use crate::config::open_paste;

pub(crate) const MAX_BYTES: usize = 1024 * 1024;
// JSON may encode each control byte as a six-byte escape.
const MAX_RECORD_BYTES: usize = 6 * MAX_BYTES + 4096;

// A reload can leave outstanding requests holding the previous Store.
static WRITES: Mutex<()> = Mutex::new(());

pub(crate) struct Store {
    records: PathBuf,
    previous: PathBuf,
    managed: Vec<Managed>,
}

pub(crate) struct Managed {
    pub path: String,
    pub file: PathBuf,
    pub title: String,
    pub language: String,
}

pub(crate) enum Condition {
    Create,
    Match(String),
}

#[derive(Debug)]
pub(crate) enum Error {
    NotFound,
    Invalid(&'static str),
    Conflict,
    TooLarge,
    Managed,
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Serialize)]
pub(crate) struct Document {
    #[serde(flatten)]
    pub meta: Meta,
    pub content: String,
}

#[derive(Serialize)]
pub(crate) struct Meta {
    pub path: String,
    pub title: String,
    pub language: String,
    pub bytes: usize,
    pub updated: u64,
    pub managed: bool,
    pub etag: String,
}

// Dynamic pastes have one atomic record. Derived fields are never trusted to disk.
#[derive(Deserialize, PartialEq, Serialize)]
struct Record {
    path: String,
    title: String,
    language: String,
    content: String,
}

#[derive(PartialEq)]
struct Snapshot {
    modified: Duration,
    permissions: Option<fs::Permissions>,
    record: Record,
}

impl Snapshot {
    fn etag(&self) -> String {
        let mut hash = Sha256::new();
        hash.update([u8::from(self.permissions.is_some())]);
        hash.update(self.modified.as_nanos().to_be_bytes());
        for field in [&self.record.path, &self.record.title, &self.record.language, &self.record.content] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field.as_bytes());
        }
        format!("\"{:x}\"", hash.finalize())
    }

    fn document(self) -> Document {
        let etag = self.etag();
        let Record { path, title, language, content } = self.record;
        let meta = Meta {
            path,
            title,
            language,
            bytes: content.len(),
            updated: self.modified.as_secs(),
            managed: self.permissions.is_some(),
            etag,
        };
        Document { meta, content }
    }
}

impl Store {
    pub fn new(dir: PathBuf, managed: Vec<Managed>) -> anyhow::Result<Self> {
        ensure!(dir.is_dir(), "paste store must be an existing directory");
        ensure!(managed.iter().all(|item| !item.path.starts_with("/p/")), "paths under /p/ are reserved for pastes");
        Ok(Self { records: dir.join("records"), previous: dir.join("previous"), managed })
    }

    pub fn list(&self) -> Result<Vec<Meta>, Error> {
        let mut items = Vec::with_capacity(self.managed.len());
        let mut add = |file: &Path, managed: Option<&Managed>| match load(file, managed) {
            Ok(snapshot) => {
                items.push((snapshot.modified, snapshot.document().meta));
                Ok(())
            }
            // A delete may race a directory scan. Configured files can also go missing.
            Err(Error::NotFound) => Ok(()),
            Err(error) => Err(error),
        };
        for item in &self.managed {
            add(&item.file, Some(item))?;
        }
        match fs::read_dir(&self.records) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry?;
                    let name = entry.file_name();
                    let Some(key) = name.to_str().and_then(|s| s.strip_suffix(".json")) else { continue };
                    if key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
                        add(&entry.path(), None)?;
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        items.sort_unstable_by(|(a, x), (b, y)| b.cmp(a).then_with(|| x.path.cmp(&y.path)));
        Ok(items.into_iter().map(|(_, meta)| meta).collect())
    }

    pub fn get(&self, path: &str) -> Result<Document, Error> {
        if let Some(item) = self.managed.iter().find(|item| item.path == path) {
            return Ok(load(&item.file, Some(item))?.document());
        }
        slug(path).ok_or(Error::NotFound)?;
        Ok(load(&self.records.join(record_name(path)), None)?.document())
    }

    pub fn put(
        &self,
        path: &str,
        content: String,
        title: Option<String>,
        language: Option<String>,
        condition: Condition,
    ) -> Result<(Meta, bool), Error> {
        check_content(&content)?;
        let managed = self.managed.iter().find(|item| item.path == path);
        let dynamic_file;
        let (file, default_title) = if let Some(item) = managed {
            if matches!(condition, Condition::Create) {
                return Err(Error::Conflict);
            }
            if title.as_ref().is_some_and(|t| t != &item.title)
                || language.as_ref().is_some_and(|l| l != &item.language)
            {
                return Err(Error::Managed);
            }
            if item.language.eq_ignore_ascii_case("yaml") || item.language.eq_ignore_ascii_case("yml") {
                check_yaml(&content)?;
            }
            (&item.file, item.title.as_str())
        } else {
            let name = slug(path).ok_or(Error::Invalid("invalid paste path"))?;
            dynamic_file = self.records.join(record_name(path));
            (&dynamic_file, name)
        };

        let _guard = WRITES.lock().unwrap_or_else(|e| e.into_inner());
        let old = match &condition {
            Condition::Create => {
                if file.try_exists()? {
                    return Err(Error::Conflict);
                }
                private_dir(&self.records)?;
                None
            }
            Condition::Match(etag) => Some(matching(file, managed, etag)?),
        };
        let prior = old.as_ref().map(|snapshot| &snapshot.record);
        let title = title.as_deref().or_else(|| prior.map(|r| r.title.as_str())).unwrap_or(default_title);
        let language = language.as_deref().or_else(|| prior.map(|r| r.language.as_str())).unwrap_or("text");
        let (title, language) = if managed.is_some() {
            (title, language)
        } else {
            check_metadata(title, language)?;
            (title.trim(), language.trim())
        };
        let record = Record { path: path.to_owned(), title: title.to_owned(), language: language.to_owned(), content };
        let permissions = old.as_ref().and_then(|snapshot| snapshot.permissions.clone());
        let temp = stage(file, &record, managed.is_some(), permissions.as_ref())?;
        if let Some(previous) = &old {
            self.backup(file, managed, previous)?;
        }
        let created = old.is_none();
        publish(temp, file, created)?;
        let modified = modified(&open_paste(file)?.0.metadata()?)?;
        Ok((Snapshot { record, modified, permissions }.document().meta, created))
    }

    pub fn delete(&self, path: &str, etag: &str) -> Result<(), Error> {
        if self.managed.iter().any(|item| item.path == path) {
            return Err(Error::Managed);
        }
        slug(path).ok_or(Error::Invalid("invalid paste path"))?;
        let file = self.records.join(record_name(path));
        let _guard = WRITES.lock().unwrap_or_else(|e| e.into_inner());
        let old = matching(&file, None, etag)?;
        self.backup(&file, None, &old)?;
        fs::remove_file(&file)?;
        sync_parent(&file)?;
        Ok(())
    }

    fn backup(&self, file: &Path, managed: Option<&Managed>, old: &Snapshot) -> Result<(), Error> {
        private_dir(&self.previous)?;
        let mut backup = self.previous.join(record_name(&old.record.path));
        if managed.is_some() {
            backup.set_extension("txt");
        }
        let temp = stage(&backup, &old.record, managed.is_some(), None)?;
        publish(temp, &backup, false)?;
        // An operator could have replaced the file while we prepared and synced both copies.
        match load(file, managed) {
            Ok(current) if &current == old => Ok(()),
            Ok(_) | Err(Error::NotFound) => Err(Error::Conflict),
            Err(error) => Err(error),
        }
    }
}

fn slug(path: &str) -> Option<&str> {
    fn valid(part: &str, max: usize) -> bool {
        part.len() <= max
            && part.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    }
    let slug = path.strip_prefix("/p/")?;
    let base = match slug.split_once('.') {
        Some((base, ext)) if valid(ext, 16) => base,
        Some(_) => return None,
        None => slug,
    };
    valid(base, 64).then_some(slug)
}

// Never use a URL as a filename, including on case-insensitive filesystems.
fn record_name(path: &str) -> String {
    format!("{:x}.json", Sha256::digest(path.as_bytes()))
}

fn check_content(content: &str) -> Result<(), Error> {
    if content.len() > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    if content.trim().is_empty() {
        return Err(Error::Invalid("paste content must not be empty"));
    }
    Ok(())
}

fn check_metadata(title: &str, language: &str) -> Result<(), Error> {
    if title.contains(char::is_control) || title.trim().is_empty() || title.trim().chars().count() > 128 {
        return Err(Error::Invalid("title must contain 1 to 128 printable characters"));
    }
    let tag = language.trim();
    if language.contains(char::is_control)
        || !(1..=32).contains(&tag.len())
        || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || b"+#._-".contains(&b))
    {
        return Err(Error::Invalid("invalid language tag"));
    }
    Ok(())
}

fn check_yaml(content: &str) -> Result<(), Error> {
    use serde_yaml_ng::Value;
    match serde_yaml_ng::from_str::<Value>(content) {
        Ok(Value::Mapping(map)) if !map.is_empty() => Ok(()),
        Ok(Value::Sequence(seq)) if !seq.is_empty() => Ok(()),
        _ => Err(Error::Invalid("expected a nonempty YAML mapping or sequence")),
    }
}

fn modified(metadata: &fs::Metadata) -> io::Result<Duration> {
    Ok(metadata.modified()?.duration_since(UNIX_EPOCH).unwrap_or_default())
}

fn load(file: &Path, managed: Option<&Managed>) -> Result<Snapshot, Error> {
    let (input, len) = open_paste(file).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => Error::NotFound,
        _ => Error::Io(error),
    })?;
    let metadata = input.metadata()?;
    let limit = if managed.is_some() { MAX_BYTES } else { MAX_RECORD_BYTES };
    if len > limit as u64 {
        return Err(Error::TooLarge);
    }
    let mut bytes = Vec::with_capacity(len as usize);
    input.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(Error::TooLarge);
    }
    let record = if let Some(item) = managed {
        let content = String::from_utf8(bytes).map_err(|_| Error::Invalid("expected UTF-8 text"))?;
        Record { path: item.path.clone(), title: item.title.clone(), language: item.language.clone(), content }
    } else {
        let record: Record = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid("invalid paste record"))?;
        if slug(&record.path).is_none() || file.file_name() != Some(record_name(&record.path).as_ref()) {
            return Err(Error::Invalid("invalid paste record path"));
        }
        check_metadata(&record.title, &record.language)?;
        record
    };
    check_content(&record.content)?;
    Ok(Snapshot { record, modified: modified(&metadata)?, permissions: managed.map(|_| metadata.permissions()) })
}

fn matching(file: &Path, managed: Option<&Managed>, etag: &str) -> Result<Snapshot, Error> {
    match load(file, managed) {
        Ok(snapshot) if snapshot.etag() == etag => Ok(snapshot),
        Ok(_) | Err(Error::NotFound) => Err(Error::Conflict),
        Err(error) => Err(error),
    }
}

fn private_dir(dir: &Path) -> io::Result<()> {
    if !dir.is_dir() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(dir)?;
        }
        #[cfg(not(unix))]
        fs::create_dir(dir)?;
        sync_parent(dir)?;
    }
    Ok(())
}

fn parent(file: &Path) -> &Path {
    file.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

fn stage(file: &Path, record: &Record, raw: bool, permissions: Option<&fs::Permissions>) -> io::Result<NamedTempFile> {
    let mut temp = NamedTempFile::new_in(parent(file))?;
    if raw {
        temp.write_all(record.content.as_bytes())?;
    } else {
        let mut writer = BufWriter::new(&mut temp);
        serde_json::to_writer(&mut writer, record).map_err(io::Error::from)?;
        writer.flush()?;
    }
    if let Some(mode) = permissions {
        temp.as_file().set_permissions(mode.clone())?;
    }
    temp.as_file().sync_all()?;
    Ok(temp)
}

fn publish(temp: NamedTempFile, file: &Path, create: bool) -> Result<(), Error> {
    let result = if create { temp.persist_noclobber(file) } else { temp.persist(file) };
    match result {
        Ok(_) => Ok(sync_parent(file)?),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => Err(Error::Conflict),
        Err(error) => Err(Error::Io(error.error)),
    }
}

fn sync_parent(_file: &Path) -> io::Result<()> {
    #[cfg(unix)]
    fs::File::open(parent(_file))?.sync_all()?;
    Ok(())
}
