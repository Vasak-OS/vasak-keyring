use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::convert::TryFrom;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::sync::Arc;
use std::sync::{Mutex as StdMutex, OnceLock};
use tokio::sync::Mutex;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{self, OwnedObjectPath, OwnedValue, Type, Value};
use zbus::{interface, Connection};
use zeroize::Zeroizing;

use crate::crypto;
use crate::portal_secret::dueno_de;
use crate::session_crypto;

fn dbus_err(msg: impl Into<String>) -> zbus::fdo::Error {
    zbus::fdo::Error::Failed(msg.into())
}

/// Lo que contesta una interfaz de Secret Service, con los nombres de error que
/// el estándar define.
///
/// `zbus::fdo::Error` sólo trae los de `org.freedesktop.DBus.Error`, y
/// `org.freedesktop.Secret.Error` —del que `IsLocked` es el que más se usa— no
/// está. No se puede agregar un nombre suelto: `zbus::Error::MethodError` es
/// `#[non_exhaustive]` y no se arma fuera del crate de zbus. Lo que sí funciona
/// es implementar [`zbus::DBusError`] a mano, porque el macro `#[interface]`
/// acepta cualquier error que lo implemente, y `zbus::message::Message::error`
/// —con el que se arma la respuesta— es público.
///
/// El derive `zbus::DBusError` habría servido con un solo prefijo, pero acá
/// hacen falta dos: los nombres del estándar de Secret Service y los de D-Bus,
/// que es lo que contesta el resto de los fallos. Por eso el nombre lo decide
/// el **variante**, no el mensaje: es el estado del llavero el que dice que está
/// bloqueado, nunca una palabra en el texto —que además lo escribe el servidor,
/// en el idioma del servidor, y es exactamente lo que un cliente no debería
/// tener que adivinar.
#[derive(Debug)]
enum SecretError {
    /// La colección está bloqueada, y por eso no sale el secreto.
    IsLocked(String),
    /// El proceso que llama no tiene permiso para acceder a este ítem.
    AccessDenied,
    /// Cualquier otro fallo, con el nombre que ya le daba `zbus::fdo::Error`.
    Plain(zbus::fdo::Error),
}

impl From<zbus::fdo::Error> for SecretError {
    fn from(e: zbus::fdo::Error) -> Self {
        Self::Plain(e)
    }
}

impl From<zbus::Error> for SecretError {
    fn from(e: zbus::Error) -> Self {
        Self::Plain(zbus::fdo::Error::ZBus(e))
    }
}

impl std::fmt::Display for SecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IsLocked(d) => write!(f, "{d}"),
            Self::AccessDenied => write!(f, "access denied"),
            Self::Plain(e) => write!(f, "{}", zbus::DBusError::description(e).unwrap_or_default()),
        }
    }
}

impl std::error::Error for SecretError {}

impl zbus::DBusError for SecretError {
    fn name(&self) -> zbus::names::ErrorName<'_> {
        match self {
            Self::IsLocked(_) => zbus::names::ErrorName::from_static_str_unchecked(
                "org.freedesktop.Secret.Error.IsLocked",
            ),
            // El nombre del **bus**, no uno inventado con prefijo `Secret`:
            // `org.freedesktop.Secret.Error.AccessDenied` no existe en ninguna
            // especificación, y un cliente que no lo reconoce lo trata como un
            // fallo genérico —igual que un llavero roto—. El nombre que sabe
            // distinguir «no tenés permiso» es el de D-Bus, y es el que libsecret
            // traduce a `SECRET_ERROR_ACCESS_DENIED`.
            Self::AccessDenied => zbus::names::ErrorName::from_static_str_unchecked(
                "org.freedesktop.DBus.Error.AccessDenied",
            ),
            Self::Plain(e) => zbus::DBusError::name(e),
        }
    }

    fn description(&self) -> Option<&str> {
        match self {
            Self::IsLocked(d) => Some(d),
            Self::AccessDenied => Some("access denied"),
            Self::Plain(e) => zbus::DBusError::description(e),
        }
    }

    fn create_reply(
        &self,
        call: &zbus::message::Header<'_>,
    ) -> zbus::Result<zbus::message::Message> {
        let name = self.name();
        // El cuerpo de un error de D-Bus es un texto, y va o no va: el nombre es
        // lo que el cliente mira, y el texto es para quien lee el diario.
        match self.description() {
            Some(d) => zbus::message::Message::error(call, name)?.build(&d),
            None => zbus::message::Message::error(call, name)?.build(&()),
        }
    }
}

/// Ruta de objeto de D-Bus, cayendo a la raíz si no es válida.
///
/// Todos los llamadores actuales pasan `"/"` o una ruta armada acá, así que el
/// `unwrap` que había no podía fallar. Pero un demonio de D-Bus que paniquea por
/// una ruta mal formada es un servicio que se puede tirar desde afuera el día
/// que alguien pase un valor de otro origen, y al lado vive `owned_path_try`
/// para cuando la entrada sí es ajena.
fn owned_path(s: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(s).unwrap_or_else(|_| {
        OwnedObjectPath::try_from("/").expect("la raíz siempre es una ruta válida")
    })
}

fn owned_path_try(s: &str) -> Result<OwnedObjectPath, zbus::fdo::Error> {
    zvariant::ObjectPath::try_from(s)
        .map(Into::into)
        .map_err(|e| zbus::fdo::Error::InvalidArgs(format!("{e}")))
}

// ── helpers ───────────────────────────────────────────────

fn now() -> u64 {
    // Cero y no un panic si el reloj está antes de 1970. Pasa con una pila RTC
    // muerta o un arranque sin red, y acá tiraba el demonio del llavero entero
    // —o sea, dejaba la sesión sin contraseñas— por una marca de tiempo que
    // sólo se usa para informar cuándo se creó o modificó una entrada.
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn u8_array_value(v: Vec<u8>) -> OwnedValue {
    OwnedValue::try_from(Value::Array(zvariant::Array::from(v))).unwrap_or(OwnedValue::from(false))
}

fn value_to_string(v: &Value<'_>) -> Option<String> {
    match v {
        Value::Str(s) => Some(s.to_string()),
        _ => None,
    }
}

fn value_to_attrmap(v: &Value<'_>) -> Option<HashMap<String, String>> {
    HashMap::<String, String>::try_from(v.clone()).ok()
}

fn extract_bytes(value: &Value<'_>) -> Result<Vec<u8>, zbus::fdo::Error> {
    Vec::<u8>::try_from(value.clone()).map_err(|_| dbus_err("expected byte array"))
}

/// Where the keyring database lives.
///
/// # Why this goes through `dirs` and is not read from the environment
///
/// It used to read `XDG_DATA_HOME` directly, with `unwrap_or_else` for the
/// fallback, and that has a hole that only shows up on a misconfigured session.
/// `var` returns `Ok("")` when the variable is **set but empty**, so the
/// fallback never fires: `PathBuf::from("")` joined with the rest yields
/// `vasak-keyring/keyring.db`, **relative to the working directory**. Same with
/// any relative value, which the XDG spec says to ignore.
///
/// For a keyring that is worse than an error. The caller creates the parent
/// directory and writes, so the database lands somewhere unpredictable — and
/// `spawn_unlock_prompt` asks `path.exists()` to decide whether there is a
/// keyring at all. Against the wrong path that answers `false`, so the daemon
/// behaves like a fresh install and the user's stored credentials look like
/// they vanished.
///
/// `dirs::data_dir()` already implements the rule, and it is one rule and not
/// two: an empty string is not an absolute path either, so both cases fall out
/// of the same check. Using it rather than a local copy is also what stops
/// every program here from getting this subtly wrong on its own.
///
/// `dirs` validates the XDG variable but only checks `HOME` for emptiness, so
/// the filter below closes the other half: a relative `HOME` would otherwise
/// come back as a relative base.
fn keyring_path() -> Option<std::path::PathBuf> {
    // En las pruebas, nunca el llavero de quien las corre.
    //
    // Pasó: una prueba de las puertas del almacén, con la puerta saboteada
    // para comprobar que la prueba fallaba, dejó pasar un `CreateItem` con la
    // sesión abierta, y `save_db` reescribió `~/.local/share/vasak-keyring/
    // keyring.db` de verdad con los ítems de la prueba. Lo salvó que el
    // demonio real tenía el llavero en memoria y lo volvió a escribir.
    // Que una prueba no escriba en disco no puede depender de que la puerta
    // que prueba funcione.
    #[cfg(test)]
    {
        keyring_path_under(Some(
            std::env::temp_dir().join(format!("vasak-keyring-pruebas-{}", std::process::id())),
        ))
    }
    #[cfg(not(test))]
    {
        keyring_path_under(dirs::data_dir())
    }
}

/// The same decision without reading the environment.
///
/// Split out so it can be tested: the environment is global to the process and
/// tests run in parallel, so one that sets a variable decides the outcome of
/// another.
///
/// Returning `None` rather than guessing is deliberate. Refusing to answer
/// makes the caller fail loudly; writing secrets to a directory nobody chose
/// does not.
fn keyring_path_under(base: Option<std::path::PathBuf>) -> Option<std::path::PathBuf> {
    let base = base.filter(|base| base.is_absolute())?;
    Some(base.join("vasak-keyring").join("keyring.db"))
}

/// La marca con qué `machine-id` se cifró la base, al lado de ella:
/// `keyring.db.machine`.
///
/// El `machine-id` sale de la sal de la maestra (`derivacion::machine_id`). Si
/// `/etc/machine-id` cambia —disco clonado, reinstalación, contenedor—, la sal
/// cambia y la maestra que entrega el inicio de sesión ya no abre la base: el
/// mismo síntoma que un cambio de contraseña, pero sin contraseña vieja que
/// tipear, porque lo que cambió es la sal. Guardando acá el identificador con el
/// que se cifró, el diálogo puede re-derivar la maestra con la sal de antes y
/// recuperar la base (vasak-keyring#38). No es secreto —`/etc/machine-id` lo lee
/// cualquiera—, así que tenerlo en claro no debilita el cifrado.
fn machine_sidecar_path(base: &std::path::Path) -> std::path::PathBuf {
    let name = base
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "keyring.db".to_string());
    base.with_file_name(format!("{name}.machine"))
}

/// El `machine-id` guardado en la marca, o `None` si no hay (una base de antes
/// de este cambio, o ninguna base) o si la marca llegó vacía.
fn read_machine_sidecar(base: &std::path::Path) -> Option<String> {
    std::fs::read_to_string(machine_sidecar_path(base))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Deja en la marca el `machine-id` de ahora, que es el de la maestra que cifra
/// la base cada vez que ésta se escribe.
///
/// Mejor esfuerzo: si falla, la base igual quedó escrita y es la que vale; lo
/// único que se pierde es la recuperación automática ante un cambio de
/// `machine-id`. Por eso no corta el guardado. Atómico y 0600 como la base, con
/// el mismo ayudante: no es secreto, pero no hay motivo para que sea más abierto
/// que ella. Si no hay `machine-id` legible no se escribe nada: una marca vacía
/// sería indistinguible de no tener marca y haría re-derivar con la sal vacía.
fn write_machine_sidecar(base: &std::path::Path) {
    let id = vasak_keyring_derivacion::machine_id();
    if id.is_empty() {
        return;
    }
    let sidecar = machine_sidecar_path(base);
    if let Err(e) = write_atomically(&sidecar, id.as_bytes()) {
        eprintln!(
            "vasak-keyring: no se pudo guardar la marca de machine-id en {}: {e}",
            sidecar.display()
        );
    }
}

/// El `machine-id` con el que se cifró la base, **sólo si difiere del de ahora**.
///
/// Vacío cuando no hay marca o cuando coincide: en ambos casos no hay nada que
/// recuperar por cambio de `machine-id`. Cuando no está vacío, el diálogo
/// re-deriva la maestra con la sal de ese identificador (vasak-keyring#38).
fn mismatched_machine_id() -> String {
    let Some(path) = keyring_path() else {
        return String::new();
    };
    match read_machine_sidecar(&path) {
        Some(viejo) if viejo != vasak_keyring_derivacion::machine_id() => viejo,
        _ => String::new(),
    }
}

/// El momento de creación de la colección, al lado de la base:
/// `keyring.db.created`.
///
/// La identidad de una colección para quien la usa —vasak-accounts ata la clave
/// de cada almacén cifrado a `ruta + Created + dueño en el bus`— tiene que
/// sobrevivir a un reinicio del demonio. `Created` salía de `now()` al registrar
/// la colección, así que cada arranque la cambiaba, y todo almacén cifrado
/// quedaba huérfano aunque el llavero conservara todos los ítems
/// (vasak-keyring#62). Acá queda el valor de la primera vez, en claro: no es
/// secreto, y estando fuera de la base se lee **antes** de desbloquearla, que es
/// cuando el demonio registra la colección y cuando alguien puede preguntarlo.
fn created_sidecar_path(base: &std::path::Path) -> std::path::PathBuf {
    let name = base
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "keyring.db".to_string());
    base.with_file_name(format!("{name}.created"))
}

/// El `Created` de la colección de la base `base`: el guardado si hay uno
/// válido, o `ahora` —que queda guardado— si no.
///
/// «Válido» es un entero mayor que cero. Una marca vacía, rota o en cero se
/// trata como ausente y se reemplaza: la alternativa es una colección con
/// `Created` en cero para siempre. Si no se puede escribir, el valor de esta
/// vez se devuelve igual —mejor una identidad que dura hasta el próximo
/// arranque que no registrar la colección—.
fn collection_created_in(base: &std::path::Path, ahora: u64) -> u64 {
    let sidecar = created_sidecar_path(base);
    let guardado = std::fs::read_to_string(&sidecar)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&created| created > 0);
    if let Some(created) = guardado {
        return created;
    }
    if let Some(parent) = sidecar.parent() {
        let _ = std::fs::create_dir_all(parent);
        let _ = std::fs::set_permissions(parent, PermissionsExt::from_mode(0o700));
    }
    // Con el reloj antes de 1970 `now()` da 0, que la próxima lectura rechaza:
    // se devuelve sin escribir, y la marca queda para cuando el reloj ande.
    if ahora == 0 {
        return ahora;
    }
    if let Err(e) = write_atomically(&sidecar, ahora.to_string().as_bytes()) {
        eprintln!(
            "vasak-keyring: no se pudo guardar el momento de creación en {}: {e}",
            sidecar.display()
        );
    }
    ahora
}

/// El `Created` de la colección por omisión: el de la base de esta persona.
/// Sin ruta de base —un entorno sin `HOME`— no hay dónde guardarlo y vale `now()`.
fn default_collection_created() -> u64 {
    match keyring_path() {
        Some(base) => collection_created_in(&base, now()),
        None => now(),
    }
}

/// In-memory master password (used to derive the DB key via Argon2). It is set
/// at login by `pam_vasak_keyring` through the PAM unlock interface and is
/// NEVER written to disk.
fn master_store() -> &'static StdMutex<Option<Zeroizing<String>>> {
    static STORE: OnceLock<StdMutex<Option<Zeroizing<String>>>> = OnceLock::new();
    STORE.get_or_init(|| StdMutex::new(None))
}

/// Adopt `password` as the in-memory master password for this session.
fn set_master_password(password: &str) {
    if let Ok(mut guard) = master_store().lock() {
        *guard = Some(Zeroizing::new(password.to_string()));
    }
}

/// Return the master password held in memory.
///
/// Lo que se guarda acá es la **maestra derivada**, no la contraseña de la
/// cuenta: los dos caminos que la entregan —el módulo de PAM y el diálogo
/// gráfico— derivan antes de mandarla, con el crate `vasak-keyring-derivacion`.
/// El demonio no deriva: usa lo que recibe tal cual.
///
/// Falls back to the `VASAK_KEYRING_PASSWORD` environment variable for
/// headless/testing scenarios only (y ahí también va la derivada). The old plaintext
/// `~/.config/vasak-keyring/master.key` file is deliberately NOT read: keeping
/// the key next to the encrypted database defeats the encryption entirely.
fn master_password() -> Option<Zeroizing<String>> {
    if let Ok(guard) = master_store().lock() {
        if let Some(pw) = guard.as_ref() {
            return Some(pw.clone());
        }
    }
    std::env::var("VASAK_KEYRING_PASSWORD")
        .ok()
        .map(Zeroizing::new)
}

/// La maestra que entregó el inicio de sesión y **no abrió** la base que hay.
///
/// Es la marca de que la base se escribió con otra contraseña: la del login la
/// validó PAM, así que si no abre no es un error de tipeo sino una base cifrada
/// con la contraseña anterior de la cuenta —lo normal después de un `passwd`
/// (vasak-keyring#38)—. Se guarda la maestra misma y no sólo la marca porque
/// sirve para dos cosas: re-cifrar la base con ella cuando la persona la abre
/// con la contraseña vieja ([`PamUnlockInterface::aplicar`]) y empezar una nueva
/// con ella si la vieja no aparece ([`PamUnlockInterface::reset`]).
///
/// Vive en memoria y nunca en disco, como la maestra adoptada; es el mismo dato
/// que estaría en [`master_store`] si la base hubiera abierto.
fn rejected_login_store() -> &'static StdMutex<Option<Zeroizing<String>>> {
    static STORE: OnceLock<StdMutex<Option<Zeroizing<String>>>> = OnceLock::new();
    STORE.get_or_init(|| StdMutex::new(None))
}

/// Anota que la maestra del inicio de sesión no abrió la base.
fn remember_rejected_login(password: &str) {
    if let Ok(mut guard) = rejected_login_store().lock() {
        *guard = Some(Zeroizing::new(password.to_string()));
    }
}

/// La maestra del inicio de sesión que no abrió la base, si la hay.
fn rejected_login() -> Option<Zeroizing<String>> {
    rejected_login_store()
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
}

fn forget_rejected_login() {
    if let Ok(mut guard) = rejected_login_store().lock() {
        *guard = None;
    }
}

/// Lo que se dice cuando la contraseña del inicio de sesión no abre la base.
const STALE_LOGIN_MESSAGE: &str = "el llavero está bloqueado: la contraseña con la que \
     iniciaste sesión no lo abre, así que está cifrado con otra —casi siempre la anterior \
     de la cuenta, de antes de cambiarla—. Abrilo una vez con esa contraseña en el diálogo \
     de desbloqueo y queda cifrado con la de ahora; si no la recordás, el diálogo permite \
     apartarlo y empezar uno nuevo.";

/// El motivo de «bloqueado», con el caso de la contraseña cambiada aparte: volver
/// a iniciar sesión —lo que dice [`LOCKED_MESSAGE`]— ahí no arregla nada.
fn locked_message() -> &'static str {
    if rejected_login().is_some() {
        STALE_LOGIN_MESSAGE
    } else {
        LOCKED_MESSAGE
    }
}

/// Message shown when the keyring cannot be written because it was never
/// unlocked. Checked before a write mutates anything, so a rejected store
/// leaves no half-created item behind that a later lookup would find.
const LOCKED_MESSAGE: &str = "el llavero está bloqueado: no hay contraseña maestra en memoria. \
     Se establece al iniciar sesión mediante pam_vasak_keyring; \
     si el demonio se reinició, hay que volver a iniciar sesión.";

/// Message shown when a write is refused because the database on disk exists and
/// this session never opened it.
const UNDECRYPTED_MESSAGE: &str = "la base del llavero del disco existe y esta sesión no la pudo \
     descifrar, así que no se escribió nada: lo que hay en memoria no es su contenido y guardarlo la \
     dejaría vacía. Hay que volver a iniciar sesión, o responder en el diálogo de desbloqueo con la \
     contraseña que la abre.";

/// Message shown when a secret cannot be read because its collection is locked.
///
/// Uno solo para los dos casos que `effectively_locked` junta —el bloqueo
/// por colección de `Service.Lock` y la falta de contraseña maestra—, porque
/// quien lo lee no puede distinguirlos desde afuera: los dos son «desbloqueá y
/// preguntá de nuevo», y el texto de la contraseña maestra [`LOCKED_MESSAGE`] ya
/// se lleva el que corresponde cuando el motivo se conoce, que es en los caminos
/// de escritura ([`escritura_bloqueada`]).
const COLLECTION_LOCKED_MESSAGE: &str = "la colección está bloqueada: hay que desbloquear el \
     llavero para leer sus secretos.";

/// Por qué no se puede escribir la base todavía, si es que no se puede.
///
/// `None` es lo normal y lo que se quiere casi siempre. `Some(motivo)` significa
/// que hay una base en el disco que esta sesión **no abrió**, y por eso lo que
/// hay en memoria no es su contenido.
///
/// El estado es global al proceso y no una bandera por colección, a propósito: la
/// base es un solo archivo con las entradas de **todas** las colecciones, así que
/// un bloqueo puesto en una colección no protegería el archivo. Una colección
/// creada después con `CreateCollection` se registraría abierta y vacía —`spawn_collection`
/// no puede saber que la base del disco es otra cosa—, y su primer `CreateItem`
/// guardaría la lista entera por encima de la que la persona tenía.
///
/// Se pone donde se descubre que la base no abre (`items_from_disk`, al sembrar
/// una colección) y se levanta en el único lugar donde una contraseña la abre de
/// verdad (`adopt_password`): tener una contraseña en memoria no dice que esa
/// contraseña haya abierto nada, que es justo lo que había antes de esto.
fn write_block() -> &'static StdMutex<Option<String>> {
    static BLOQUEO: OnceLock<StdMutex<Option<String>>> = OnceLock::new();
    BLOQUEO.get_or_init(|| StdMutex::new(None))
}

/// Prohíbe escribir la base hasta que una contraseña la abra.
fn block_writes() {
    if let Ok(mut bloqueo) = write_block().lock() {
        *bloqueo = Some(UNDECRYPTED_MESSAGE.to_string());
    }
}

/// Levanta el bloqueo, desde el lugar donde una contraseña abrió la base.
fn unblock_writes() {
    if let Ok(mut bloqueo) = write_block().lock() {
        *bloqueo = None;
    }
}

/// El motivo por el que no se puede escribir ahora, o `None` si se puede.
fn writes_blocked() -> Option<String> {
    write_block()
        .lock()
        .ok()
        .and_then(|bloqueo| bloqueo.clone())
}

/// Por qué una escritura no puede seguir ahora, si es que no puede.
///
/// Los dos motivos se leen **una vez** y se devuelven tipados, y no como un
/// texto, porque quien contesta por el bus tiene que poder ponerles nombres de
/// error distintos a cada uno —[`escritura_bloqueada`]— y preguntar dos veces por
/// el mismo estado es leerlo en dos momentos que pueden no ser el mismo.
enum Escritura {
    /// Se puede escribir.
    Allowed,
    /// No hay contraseña maestra en memoria: la colección está bloqueada.
    Bloqueado,
    /// Hay una base en el disco que esta sesión no abrió.
    SinBaseDescifrada(String),
}

fn estado_de_escritura() -> Escritura {
    // El bloqueo va antes que la contraseña, y no después: tener una en memoria
    // no dice que haya abierto la base, y una que no la abre es precisamente el
    // caso que hay que parar.
    if let Some(motivo) = writes_blocked() {
        return Escritura::SinBaseDescifrada(motivo);
    }
    match master_password() {
        Some(_) => Escritura::Allowed,
        None => Escritura::Bloqueado,
    }
}

/// Checked before a write mutates anything, so a rejected store leaves no
/// half-created item behind that a later lookup would find.
///
/// `String` y no `zbus::fdo::Error` porque no todos los que preguntan están
/// hablando por el bus: el backend del portal necesita el texto para el diario.
fn ensure_unlocked() -> Result<(), String> {
    match estado_de_escritura() {
        Escritura::Allowed => Ok(()),
        Escritura::Bloqueado => Err(locked_message().to_string()),
        Escritura::SinBaseDescifrada(motivo) => Err(motivo),
    }
}

/// Falla si una escritura no puede seguir ahora, con el nombre del estándar.
///
/// Es [`ensure_unlocked`] con el motivo tipado: el portal pide el texto y los
/// métodos de D-Bus el nombre, y los dos leen el mismo estado una vez.
///
/// Los dos motivos de [`estado_de_escritura`] se separan, y por eso el nombre se
/// decide por el **estado** y no por el texto del motivo:
///
/// - Sin contraseña maestra no hay nada que leer ni que escribir: eso es
///   `IsLocked`, y es lo que [`ItemInterface::get_secret`] contesta cuando la
///   colección está bloqueada. Es el mismo nombre porque es la misma situación
///   desde el punto de vista del cliente.
/// - «La base del disco existe y esta sesión no la abrió» **no** es un bloqueo
///   de la colección: la colección puede estar abierta y consultable, lo que no
///   se puede es escribir un archivo que ya tiene. `IsLocked` ahí mandaría al
///   cliente a un camino de desbloqueo que no abre la base —no hay contraseña
///   que la abra en esta sesión— y por eso sigue siendo un `Failed`, con el
///   texto entero que dice qué hacer.
fn escritura_bloqueada() -> Result<(), SecretError> {
    match estado_de_escritura() {
        Escritura::Allowed => Ok(()),
        Escritura::Bloqueado => Err(SecretError::IsLocked(locked_message().to_string())),
        Escritura::SinBaseDescifrada(motivo) => Err(SecretError::Plain(dbus_err(motivo))),
    }
}

/// Whether a collection (or an item inside it) can serve secrets right now.
///
/// There are two independent notions of "locked": the per-collection flag that
/// `Service.Lock`/`Unlock` toggles, and whether a master password is held in
/// memory. Only the first one used to reach the `Locked` property, and it
/// starts out `false` when the default collection is registered — so the
/// property answered "unlocked" while every operation failed with
/// `LOCKED_MESSAGE`. libsecret reads exactly this property to decide whether it
/// has to unlock before using the keyring; seeing `false` it went straight to
/// the operation and surfaced the raw error, which is why applications reported
/// that there was no keyring service instead of asking to unlock it.
fn effectively_locked(collection_locked: bool) -> bool {
    collection_locked || master_password().is_none()
}

/// El esquema que protege el almacén de cuentas de Vasak-OS.
///
/// Los ítems con este esquema en `xdg:schema` sólo se le entregan al
/// sincronizador: la conexión que tenga tomado `ar.net.vasak.os.AccountsSync` en
/// el bus **y** cuyo ejecutable sea `/usr/bin/vasak-accounts-sync`. Ver
/// [`ACCOUNTS_SYNC_GUARD`].
const ACCOUNTS_STORE_SCHEMA: &str = "ar.net.vasak.os.AccountsStore";

/// El esquema que protege la clave privada S/MIME de una identidad.
///
/// Misma puerta que [`ACCOUNTS_STORE_SCHEMA`] —sólo el sincronizador, por nombre
/// de bus y ejecutable—, pero esquema propio: la clave S/MIME es material
/// distinto de la clave del almacén, y separarla deja ponerle otra retención o
/// enumerarla aparte sin tocar la del almacén. El servicio la guarda y la lee con
/// el Secret Service (`CreateItem` con `replace`, `SearchItems`/`GetSecret`); el
/// manejo de la clave y la cripto S/MIME viven en `vasak-accounts-sync`, no acá.
/// Ver `vasak-mail#78`.
const SMIME_SCHEMA: &str = "ar.net.vasak.os.SmimeKey";

/// El esquema que protege la clave privada OpenPGP de una identidad (y su
/// passphrase: dos ítems por cuenta, `secret-key` y `passphrase`).
///
/// Misma puerta que [`SMIME_SCHEMA`] —sólo el sincronizador, por nombre de bus y
/// ejecutable—, pero esquema propio, por lo mismo que S/MIME: es material
/// distinto y se enumera o retiene aparte. El material y la cripto OpenPGP viven
/// en `vasak-accounts-sync` (`sync/src/store/pgp_key.rs`), no acá. Es la
/// precondición de llavero de vasak-accounts#21 PR5: ninguna clave privada
/// OpenPGP real se guarda antes de que esta puerta exista. Ver
/// `Vasak-OS/vasak-keyring#64`.
const PGP_SCHEMA: &str = "ar.net.vasak.os.PgpKey";

/// El esquema de los secretos de vasak-assistant (Lince).
///
/// Cubre la clave del proveedor de modelo (`purpose=provider`, buscada también
/// por `url`) y la llave de la memoria (`purpose=memory`). Sólo los toca
/// vasak-assistant, por nombre de bus y ejecutable: antes la clave del proveedor
/// era un ítem común que cualquier proceso de la sesión podía leer o plantar
/// (Vasak-OS/vasak-keyring#55).
const ASSISTANT_SCHEMA: &str = "ar.net.vasak.os.Assistant";

/// Quién puede tocar los ítems de un esquema protegido: la conexión que tenga
/// tomado `bus_name` en el bus de sesión **y** cuyo ejecutable sea `executable`.
///
/// Ninguna de las dos condiciones alcanza sola: un nombre lo toma cualquiera que
/// llegue primero, y el ejecutable es lo que no se finge. Ver
/// [`caller_is_authorized`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SchemaGuard {
    executable: &'static str,
    bus_name: &'static str,
}

/// El ejecutable del sincronizador de cuentas.
const ACCOUNTS_SYNC_EXECUTABLE: &str = "/usr/bin/vasak-accounts-sync";

/// El nombre con el que el sincronizador se presenta en el bus de sesión.
///
/// El sincronizador lo pide **después** de publicar el almacén
/// (`sync/src/main.rs`, `StoreService::start` antes del `request_name`). Hoy no
/// pide la clave en ese intervalo —las cuentas se abren con `accounts_listed`,
/// que viene después—, pero si algún día la pidiera, este control se la negaría.
const ACCOUNTS_SYNC_BUS_NAME: &str = "ar.net.vasak.os.AccountsSync";

/// La puerta del almacén de cuentas y de la clave S/MIME.
const ACCOUNTS_SYNC_GUARD: SchemaGuard = SchemaGuard {
    executable: ACCOUNTS_SYNC_EXECUTABLE,
    bus_name: ACCOUNTS_SYNC_BUS_NAME,
};

/// La puerta de los secretos de vasak-assistant.
const ASSISTANT_GUARD: SchemaGuard = SchemaGuard {
    executable: "/usr/bin/vasak-assistant",
    bus_name: "ar.net.vasak.os.Assistant",
};

/// Los esquemas protegidos y la puerta de cada uno.
///
/// La puerta es por **pertenencia** a esta tabla y no por igualdad a una sola
/// constante: cada esquema que se agregue acá queda con la misma protección
/// —entrega, escritura, borrado y descripción restringidos a su ejecutable—
/// sin repetir la regla en cada sitio que la consulta. Y es **por esquema**: el
/// autorizado de uno no toca los ítems de otro, así que vasak-assistant no lee
/// el almacén de cuentas ni el sincronizador la clave del asistente.
const PROTECTED_SCHEMAS: &[(&str, SchemaGuard)] = &[
    (ACCOUNTS_STORE_SCHEMA, ACCOUNTS_SYNC_GUARD),
    (SMIME_SCHEMA, ACCOUNTS_SYNC_GUARD),
    (PGP_SCHEMA, ACCOUNTS_SYNC_GUARD),
    (ASSISTANT_SCHEMA, ASSISTANT_GUARD),
];

const ATRIBUTO_ESQUEMA: &str = "xdg:schema";

/// Obtiene el PID del proceso que envió el mensaje D-Bus.
///
/// Pregunta al bus de sesión por el PID asociado a la conexión del remitente.
/// Si algo falla, devuelve `None`.
async fn pid_del_emisor(conn: &Connection, cabecera: &zbus::message::Header<'_>) -> Option<u32> {
    let emisor = cabecera.sender()?;
    let respuesta = conn
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "GetConnectionUnixProcessID",
            &(emisor.as_str(),),
        )
        .await
        .ok()?;
    respuesta.body().deserialize().ok()
}

/// La ruta del ejecutable de un proceso, sin el adorno de los borrados.
///
/// `readlink /proc/<pid>/exe` no devuelve la ruta del archivo: devuelve la del
/// inodo que se está ejecutando, y si ese archivo ya no está —porque `pacman`
/// lo desenlazó para instalar la versión nueva— le cuelga `" (deleted)"` al
/// final. Comprobado sobre un binario borrado en caliente: `readlink` da
/// `/tmp/x/miapp (deleted)`.
///
/// Sin quitarlo, una actualización del sistema con el autorizado de una puerta
/// corriendo —el sincronizador, el asistente— le negaría el acceso al proceso
/// **legítimo** en cada `GetSecret` hasta que se reinicie, y el síntoma —«el
/// almacén de cuentas se rompió después de actualizar»— no lleva a ninguna
/// parte. Falla cerrado, que
/// es lo correcto; lo que no es correcto es que falle.
///
/// El sufijo se quita y no se recorta: la comparación de abajo sigue siendo
/// exacta contra la ruta entera, así que quitarlo no abre la puerta a que un
/// `/usr/bin/vasak-accounts-sync.malicioso` pase por el autorizado.
///
/// El `Err` es el motivo, y no se traga: un `.ok()` acá es lo que dejó a la
/// puerta rechazando al sincronizador sin que nada lo dijera, cuando la unidad
/// tenía un namespace de usuario propio y la lectura daba `EACCES`. Lo mismo
/// pasa con un autorizado que se marca no volcable (`PR_SET_DUMPABLE=0`): para
/// el llavero, sin `CAP_SYS_PTRACE`, su `/proc/<pid>/exe` da `EACCES`.
fn ejecutable_de(pid: u32) -> Result<String, std::io::Error> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|r| r.to_string_lossy().into_owned())
        .map(|r| sin_adorno_de_borrado(&r).to_string())
}

/// Saca el `" (deleted)"` que el kernel le cuelga a un inodo sin archivo.
///
/// Va aparte de `ejecutable_de` por la misma razón que `is_expected_executable` va
/// aparte de `caller_is_authorized`: la regla se prueba sola, sin
/// un proceso que haya que arrancar ni un `/proc` que haya que existido. Que la
/// cadena con el adorno llegue como llega, eso lo comprueba la otra prueba, que
/// sí arranca un proceso de verdad.
fn sin_adorno_de_borrado(ruta: &str) -> &str {
    ruta.strip_suffix(SUFIJO_DE_BORRADO).unwrap_or(ruta)
}

/// Lo que le cuelga el kernel a la ruta de un inodo que ya no tiene archivo.
const SUFIJO_DE_BORRADO: &str = " (deleted)";

/// La puerta del esquema protegido de un ítem, si lo tiene.
fn item_guard(item: &ItemInfo) -> Option<SchemaGuard> {
    attributes_guard(&item.attributes)
}

/// La puerta del esquema protegido que lleva una lista de atributos, si lleva
/// uno.
///
/// Aparte de [`item_guard`] porque `CreateItem` la necesita sobre los atributos
/// que **llegan**, antes de que haya un ítem.
fn attributes_guard(atributos: &HashMap<String, String>) -> Option<SchemaGuard> {
    let esquema = atributos.get(ATRIBUTO_ESQUEMA)?;
    PROTECTED_SCHEMAS
        .iter()
        .find(|(protegido, _)| protegido == esquema)
        .map(|(_, guard)| *guard)
}

/// Las puertas que quien llama pasa, de entre las que pide el pedido.
///
/// `needed` son las puertas de los ítems protegidos que el pedido toca —leerlos,
/// describirlos, reemplazarlos, borrarlos o crear uno con su esquema—, con
/// repetidas si las hay. Si no toca ninguno, no se le pregunta nada al bus: la
/// puerta cuesta dos idas y vueltas y una lectura de `/proc` por esquema, y cada
/// contraseña del navegador no tiene por qué pagarlas.
///
/// Cada puerta se mira por separado: quien pasa la del asistente no pasa por eso
/// la del almacén. El estado se toma un momento para copiar los ejecutables
/// esperados y se suelta antes de ir al bus.
async fn authorized_guards(
    conn: &Connection,
    cabecera: &zbus::message::Header<'_>,
    state: &Mutex<KeyringState>,
    needed: &[SchemaGuard],
) -> Vec<SchemaGuard> {
    if needed.is_empty() {
        return Vec::new();
    }
    let esperados: Vec<(SchemaGuard, String)> = {
        let state = state.lock().await;
        let mut distintas: Vec<SchemaGuard> = Vec::new();
        for guard in needed {
            if !distintas.contains(guard) {
                distintas.push(*guard);
            }
        }
        distintas
            .into_iter()
            .map(|guard| (guard, state.expected_executable(guard)))
            .collect()
    };
    let mut pasadas = Vec::new();
    for (guard, esperado) in esperados {
        if caller_is_authorized(conn, cabecera, guard.bus_name, &esperado).await {
            pasadas.push(guard);
        }
    }
    pasadas
}

/// Si quien llama pasa **todas** las puertas que pide el pedido. Sin puertas,
/// sí, y sin ir al bus.
///
/// Es la misma puerta que protege `GetSecret` desde Vasak-OS/vasak-keyring#24.
/// Leer la clave era la mitad: con `CreateItem`, `SetSecret` o los borrados, un
/// proceso cualquiera **elegía** la clave con la que se abre la base, y con
/// `SearchItems` y `Attributes` encontraba el ítem para hacerlo
/// (Vasak-OS/vasak-keyring#29 y #30).
async fn passes_guards(
    conn: &Connection,
    cabecera: &zbus::message::Header<'_>,
    state: &Mutex<KeyringState>,
    needed: &[SchemaGuard],
) -> bool {
    let pasadas = authorized_guards(conn, cabecera, state, needed).await;
    needed.iter().all(|guard| pasadas.contains(guard))
}

/// Si un ítem coincide con lo que se busca: tiene cada atributo pedido con ese
/// valor. Un mapa vacío coincide con todos, como pide la especificación.
fn coincide(item: &ItemInfo, buscados: &HashMap<String, String>) -> bool {
    buscados
        .iter()
        .all(|(k, v)| item.attributes.get(k) == Some(v))
}

/// Las puertas de los ítems protegidos que guarda una colección, con
/// repetidas. Vacía si no guarda ninguno o no existe.
fn collection_guards(state: &KeyringState, ruta: &str) -> Vec<SchemaGuard> {
    state
        .collections
        .get(ruta)
        .map(|col| {
            col.items
                .iter()
                .filter_map(|ip| state.items.get(ip).and_then(item_guard))
                .collect()
        })
        .unwrap_or_default()
}

/// La puerta del ítem de esa ruta, si es protegido. Uno que no existe no lo es:
/// el que llama recibe el mismo «no encontrado» de siempre.
async fn path_guard(state: &Mutex<KeyringState>, ruta: &str) -> Option<SchemaGuard> {
    state.lock().await.items.get(ruta).and_then(item_guard)
}

/// Si a quien pregunta se le puede entregar este ítem.
///
/// Es la decisión sola, sin bus ni async, a propósito. El «quién pregunta» ya
/// está resuelto para cuando se la llama: `autorizadas` son las puertas que pasó,
/// lo que devuelve [`authorized_guards`]. Un ítem protegido se entrega sólo si
/// su puerta está entre ésas: haber pasado la de otro esquema no alcanza.
///
/// Una regla de dos líneas tiene que poder probarse sin montar nada, y por eso
/// vive acá y no repartida en los dos métodos que la usan: los dos la llaman,
/// ninguno la reimplementa. Y separada de la puerta, porque la puerta se puede
/// romper sin que se rompa esta, así que las pruebas de las dos cosas tienen que
/// poder fallar por separado.
///
/// Un secreto del portal no se le entrega a nadie, autorizado o no: el portal no
/// tiene a nadie autorizado en el bus (Vasak-OS/vasak-keyring#33). Va acá y no
/// sólo en los métodos porque es la segunda mirada, la que se hace con el
/// candado tomado.
fn access_allowed(item: &ItemInfo, autorizadas: &[SchemaGuard]) -> bool {
    !is_portal_item(item) && item_guard(item).is_none_or(|guard| autorizadas.contains(&guard))
}

/// Si el proceso que llama pasa la puerta de un esquema protegido.
///
/// Hacen falta las dos cosas de [`owns_name_and_executable`]: que la conexión
/// que llama sea la dueña de `bus_name`, y que el ejecutable de su pid sea
/// `esperado`. Cada esquema tiene su puerta, y pasar una no dice nada de las
/// otras: quien llama a esta función ya eligió cuál mira. Cualquier cosa que no se pueda averiguar —tampoco un
/// `/proc/<pid>/exe` que no se deja leer— es un no.
///
/// `bus_name` y `esperado` salen de la [`SchemaGuard`] del esquema en
/// [`PROTECTED_SCHEMAS`]; `esperado` es siempre su `executable` fuera de las
/// pruebas: lo resuelve [`KeyringState::expected_executable`], que no se cambia
/// desde ningún lado del demonio.
///
/// **Lo que esto autentica es el binario, no a quien lo ejecuta.** Un proceso del
/// mismo UID al que el autorizado le pase su conexión D-Bus la usa sin problema
/// —el bus devuelve el PID de quien *abrió* la conexión, no el de quien
/// escribe— y el código inyectado dentro del propio autorizado pasa el control
/// de la misma manera. Ninguna comprobación más sobre `/proc` cierra esos dos
/// casos: hacen falta un UID propio o un sandbox. Está anotado igual en el
/// `README.md`, y es la misma frontera que ya tenían `vasak-permissions` y el
/// control del portal.
async fn caller_is_authorized(
    conn: &Connection,
    cabecera: &zbus::message::Header<'_>,
    bus_name: &str,
    esperado: &str,
) -> bool {
    let emisor = match cabecera.sender() {
        Some(emisor) => emisor.as_str().to_owned(),
        None => {
            eprintln!(
                "vasak-keyring: se rechaza el acceso a un ítem protegido por {bus_name} que vino \
                 sin emisor en la cabecera"
            );
            return false;
        }
    };

    let duenia = match dueno_de(conn, bus_name).await {
        Ok(duenia) => duenia,
        Err(e) => {
            eprintln!(
                "vasak-keyring: se rechaza el acceso a un ítem protegido de {emisor}: no se pudo \
                 preguntar al bus quién tiene {bus_name}: {e}"
            );
            return false;
        }
    };

    let ejecutable = match ejecutable_del_emisor(conn, cabecera).await {
        Ok(ejecutable) => ejecutable,
        Err(motivo) => {
            // Sin ejecutable no hay puerta: el nombre solo no alcanza. Si esto
            // aparece con el autorizado de verdad, lo primero es mirar si su
            // unidad o la del llavero volvió a tener un namespace de usuario
            // propio, o si el autorizado se marcó como no volcable.
            eprintln!(
                "vasak-keyring: se rechaza el acceso a un ítem protegido por {bus_name} de \
                 {emisor}: {motivo}, y sin el ejecutable el nombre no alcanza"
            );
            return false;
        }
    };

    if owns_name_and_executable(&emisor, duenia.as_deref(), Some(&ejecutable), esperado) {
        return true;
    }

    if duenia.as_deref() == Some(emisor.as_str()) {
        eprintln!(
            "vasak-keyring: se rechaza el acceso a un ítem protegido de {emisor}: tiene \
             {bus_name} pero su ejecutable es {ejecutable} y no {esperado}"
        );
    } else {
        match duenia.as_deref() {
            Some(duenia) => eprintln!(
                "vasak-keyring: se rechaza el acceso a un ítem protegido de {emisor}: \
                 {bus_name} lo tiene {duenia}"
            ),
            None => eprintln!(
                "vasak-keyring: se rechaza el acceso a un ítem protegido de {emisor}: en el bus \
                 nadie tiene {bus_name}, así que su autorizado no está andando"
            ),
        }
    }
    false
}

/// El ejecutable de quien llama, o el motivo por el que no se pudo saber.
///
/// El pid se le pregunta al bus, que es el único que lo sabe, y de ahí sale el
/// ejecutable. Cualquiera de los dos pasos que falle es un `Err` con el motivo
/// —un pid que el bus no da, un `/proc/<pid>/exe` que no existe o no se deja
/// leer—, y para la puerta todos son un no.
async fn ejecutable_del_emisor(
    conn: &Connection,
    cabecera: &zbus::message::Header<'_>,
) -> Result<String, String> {
    // `match` y no `let...else`: el inicializador de un `let...else` no
    // parsea cuando termina en `.await`, y esto vive dentro de un `async fn`.
    let pid = match pid_del_emisor(conn, cabecera).await {
        Some(pid) => pid,
        None => return Err("el bus no dio su pid".to_owned()),
    };

    // En un hilo aparte: esto corre en el hilo del bus, y una lectura
    // bloqueante ahí frena a todos los demás pedidos mientras tanto.
    tokio::task::spawn_blocking(move || ejecutable_de(pid))
        .await
        .map_err(|e| format!("se cortó la lectura de /proc/{pid}/exe: {e}"))?
        .map_err(|e| format!("no se pudo leer /proc/{pid}/exe: {e}"))
}

/// Si la conexión que llama es la autorizada por una puerta.
///
/// Dos condiciones y hacen falta las dos:
///
/// 1. La conexión tiene que tener tomado el `bus_name` de la puerta
///    (`duenia` es quién lo tiene). La contesta el bus.
/// 2. El ejecutable de su pid tiene que ser `esperado`. Un `None` —no se pudo
///    leer— es un no: el nombre solo lo puede tener cualquiera que haya llegado
///    primero, y el ejecutable es lo que no se puede fingir.
fn owns_name_and_executable(
    emisor: &str,
    duenia: Option<&str>,
    ejecutable: Option<&str>,
    esperado: &str,
) -> bool {
    duenia == Some(emisor) && ejecutable.is_some_and(|ruta| is_expected_executable(ruta, esperado))
}

/// Si esta ruta de ejecutable es la que espera la puerta.
///
/// La comparación es exacta y no por prefijo, y eso es el punto: con un
/// `starts_with`, `/usr/bin/vasak-accounts-sync.malicioso` —o cualquier
/// `...-sync2`, o `/usr/bin/vasak-assistant2`— pasaría por el autorizado. No hace falta ser root para
/// exploitear eso, alcanza con poder dejar un archivo en un directorio que esté
/// en el `PATH` del atacante... salvo que el camino esté completo, que es
/// justamente por lo que se compara contra la ruta entera y no contra el
/// nombre. Separáda de `caller_is_authorized` para que se pueda
/// probar sin un bus: la de acá es la regla, y una regla que no se prueba sola
/// termina cediendo en el `if` de arriba.
fn is_expected_executable(ejecutable: &str, esperado: &str) -> bool {
    ejecutable == esperado
}

// ── El espacio de nombres del portal ───────────────────────
//
// Los secretos maestros que el backend del portal le da a cada aplicación son
// del demonio, no de quien habla por el Secret Service. Antes cualquier proceso
// de la sesión podía plantar el de una aplicación antes de que lo pidiera
// (`CreateItem`), reemplazarlo (`CreateItem` con `replace`, `SetSecret`),
// leerlo (`GetSecret`) o borrarlo, y la aplicación terminaba cifrando con una
// clave que el otro conocía (Vasak-OS/vasak-keyring#33).
//
// La regla es «nadie desde el bus», sin excepción y sin preguntarle nada a
// nadie: el backend del portal corre adentro del demonio y lee el estado
// directo, así que no hay ningún cliente legítimo del Secret Service para estos
// ítems. No es la puerta del almacén de cuentas, que deja pasar a uno: acá no
// pasa ni el sincronizador.
//
// Y no sólo se niegan: **no existen** para el bus. No se publican como
// objetos, no aparecen en `Items` ni en `SearchItems`, y `GetSecrets` los
// omite. Negarlos con `AccessDenied` en un listado dejaría saber qué
// aplicaciones usan el portal, y cada método nuevo tendría que acordarse de la
// negación. Los métodos de `Item` igual los niegan, como segunda capa, por si
// algún camino futuro llega a publicar uno.

/// El esquema con el que el backend del portal guarda el secreto maestro de
/// cada aplicación, por convención de freedesktop.
pub const PORTAL_SCHEMA: &str = "org.freedesktop.portal.Secret";

/// El atributo con el que el demonio marca los secretos maestros que crea.
///
/// Sirve para una sola cosa: distinguir los que creó el demonio de los que ya
/// estaban en el llavero antes de esta versión. Hasta acá cualquier proceso
/// podía crear un ítem con el esquema del portal, y uno plantado y uno legítimo
/// son indistinguibles —el mismo nombre, los mismos atributos, 64 bytes que
/// cualquiera sabe generar—.
///
/// La marca sola **no alcanza**: un demonio de antes no la reservaba, así que
/// en una base escrita por él la pudo haber puesto cualquiera, marca incluida.
/// Por eso vale sólo en una base con [`PORTAL_NAMESPACE_FORMAT`], que escribe
/// únicamente un demonio que no deja crearla desde el bus; en una de antes se
/// quita al cargar (ver [`trusted_attributes`]). Ver [`app_master_secret`].
const PORTAL_ORIGIN_ATTRIBUTE: &str = "vasak-keyring:origin";
const PORTAL_ORIGIN_VALUE: &str = "portal-backend";

/// El formato de base desde el que el espacio del portal está cerrado.
///
/// Una base con `format` menor la escribió un demonio que dejaba crear ítems con
/// el esquema del portal y con [`PORTAL_ORIGIN_ATTRIBUTE`] desde el bus. Cada
/// guardado escribe éste; un demonio de antes que la vuelva a guardar pierde el
/// campo —no lo conoce— y la base vuelve a ser de antes, que es justo lo que
/// fue mientras ese demonio corría.
pub const PORTAL_NAMESPACE_FORMAT: u32 = 1;

/// Los atributos de un ítem leído de una base con formato `format`, con la
/// marca de origen del portal quitada si la base es de antes de
/// [`PORTAL_NAMESPACE_FORMAT`].
///
/// Quitada y no renombrada: el ítem sigue teniendo el esquema del portal, así
/// que sigue fuera del bus, pero deja de ser uno que el backend entrega. La
/// aplicación recibe uno nuevo, como con cualquier secreto de antes.
fn trusted_attributes(
    attributes: &HashMap<String, String>,
    format: u32,
) -> HashMap<String, String> {
    if format >= PORTAL_NAMESPACE_FORMAT {
        return attributes.clone();
    }
    let trusted: HashMap<String, String> = attributes
        .iter()
        .filter(|(key, _)| !same_skeleton(key, PORTAL_ORIGIN_ATTRIBUTE))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    if trusted.len() != attributes.len() {
        eprintln!(
            "vasak-keyring: un ítem de una base de antes de 0.7.9 traía la marca de origen del \
             portal, que entonces podía poner cualquiera: se le quita (Vasak-OS/vasak-keyring#33)"
        );
    }
    trusted
}

/// Lo que queda de un texto para compararlo contra un nombre reservado: sólo
/// letras y dígitos ASCII, en minúscula.
///
/// Es a propósito más ancho que la búsqueda del portal, que compara exacto. La
/// búsqueda sólo encuentra lo que tiene los atributos exactos, así que un
/// parecido —`Org.Freedesktop.Portal.Secret`, un espacio al final, un espacio
/// de ancho cero, `xdg_schema` por `xdg:schema`— hoy no se le daría a ninguna
/// aplicación. Pero que la reserva sea más ancha que la búsqueda es lo que hace
/// que la búsqueda se pueda aflojar mañana sin abrir el agujero de nuevo, y que
/// nadie pueda dejar en el llavero algo que en un listado se lea como un
/// secreto del portal.
fn skeleton(text: &str) -> impl Iterator<Item = char> + '_ {
    text.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
}

/// Si dos textos son el mismo nombre para la reserva. Ver [`skeleton`].
fn same_skeleton(a: &str, b: &str) -> bool {
    skeleton(a).eq(skeleton(b))
}

/// Si una lista de atributos es de un secreto del portal.
///
/// Lo es si **algún** par lleva el esquema del portal —con la clave y el valor
/// comparados por [`skeleton`]— o si lleva la marca de origen, con cualquier
/// valor. Se recorren todos los pares y no se busca la clave exacta: un mapa
/// con `xdg:schema` y `XDG:Schema` a la vez tiene dos claves distintas, y la
/// que importa puede ser cualquiera de las dos.
fn is_portal_attributes(attributes: &HashMap<String, String>) -> bool {
    attributes.iter().any(|(key, value)| {
        same_skeleton(key, PORTAL_ORIGIN_ATTRIBUTE)
            || (same_skeleton(key, ATRIBUTO_ESQUEMA) && same_skeleton(value, PORTAL_SCHEMA))
    })
}

/// Si un ítem es un secreto del portal.
fn is_portal_item(item: &ItemInfo) -> bool {
    is_portal_attributes(&item.attributes)
}

/// Si el ítem de esa ruta es un secreto del portal. Uno que no existe no lo es.
async fn is_portal_path(state: &Mutex<KeyringState>, path: &str) -> bool {
    state
        .lock()
        .await
        .items
        .get(path)
        .is_some_and(is_portal_item)
}

/// Si una colección guarda algún secreto del portal.
fn holds_portal_items(state: &KeyringState, collection: &str) -> bool {
    state.collections.get(collection).is_some_and(|col| {
        col.items
            .iter()
            .any(|ip| state.items.get(ip).is_some_and(is_portal_item))
    })
}

/// De estas rutas, las que se publican en el bus: todas menos las del portal.
///
/// Es el único lugar que lo decide, y lo usan los caminos que publican ítems
/// —el arranque y el desbloqueo—, para que ninguno publique un secreto del
/// portal por su cuenta.
fn published_paths(state: &KeyringState, paths: &[String]) -> Vec<String> {
    paths
        .iter()
        .filter(|ip| {
            state
                .items
                .get(ip.as_str())
                .is_some_and(|item| !is_portal_item(item))
        })
        .cloned()
        .collect()
}

/// El negativo de un método de `Item` sobre un secreto del portal.
fn portal_denied() -> zbus::fdo::Error {
    zbus::fdo::Error::AccessDenied(
        "el ítem es un secreto del portal: sólo lo usa el propio llavero".into(),
    )
}

/// Un turno para guardar la base: se toma **antes** de la foto de las entradas
/// y se suelta después de escribir.
///
/// Cada camino que guarda fotografía la lista entera y después la escribe. Sin
/// turno, dos guardados se podían cruzar y el que escribía último dejaba en el
/// disco una foto más vieja, sin lo que el otro había agregado. Con el re-cifrado
/// de vasak-keyring#38 es peor: una foto tomada antes de migrar, escrita después
/// con la maestra nueva, pisa la base migrada.
///
/// Se toma siempre antes que el candado del estado, nunca al revés, para que los
/// dos no se puedan trabar entre sí.
fn save_turn() -> &'static Mutex<()> {
    static TURN: OnceLock<Mutex<()>> = OnceLock::new();
    TURN.get_or_init(|| Mutex::new(()))
}

/// Writes every item to the encrypted database.
///
/// Returns an error instead of only logging one: a store that cannot reach the
/// disk used to answer the client with success, so an application believed a
/// password was saved and only found out at the next login that it was gone.
fn save_db(items: &[ItemInfo]) -> Result<(), String> {
    let path = keyring_path().ok_or("no se pudo determinar la ruta del llavero (¿falta HOME?)")?;
    write_to(&path, items)
}

/// Lo mismo, con la ruta dada.
///
/// La ruta entra por parámetro para que las pruebas puedan apuntarla a un
/// directorio propio: `keyring_path` sale del entorno, que es del proceso
/// entero, y una prueba que escribiera ahí tocaría el llavero de quien la corre.
fn write_to(path: &std::path::Path, items: &[ItemInfo]) -> Result<(), String> {
    // El bloqueo va **dentro** de la escritura y no repetido en cada llamador:
    // esta función es la única que toca el archivo, así que acá queda la última
    // palabra sobre qué se puede escribir —hoy y para lo que se agregue después—,
    // en vez de depender de que cada camino nuevo se acuerde de preguntar.
    if let Some(motivo) = writes_blocked() {
        return Err(motivo);
    }
    let pwd = master_password().ok_or(LOCKED_MESSAGE)?;
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
        // The directory name alone leaks nothing, but its listing shouldn't be
        // readable by other local users either.
        let _ = std::fs::set_permissions(parent, PermissionsExt::from_mode(0o700));
    }
    let db_items: Vec<crypto::SecretItem> = items
        .iter()
        .map(|i| crypto::SecretItem {
            label: i.label.clone(),
            attributes: i.attributes.clone(),
            secret: i.secret.clone(),
        })
        .collect();
    let db = crypto::KeyringDatabase {
        format: PORTAL_NAMESPACE_FORMAT,
        items: db_items,
    };
    let data = crypto::encrypt_database(&db, pwd.as_str())
        .map_err(|e| format!("no se pudo cifrar el llavero: {e}"))?;

    write_atomically(path, &data)
        .map_err(|e| format!("no se pudo escribir {}: {e}", path.display()))?;

    // La base quedó cifrada con la maestra de ahora; deja al lado con qué
    // `machine-id` fue, para poder recuperarla si cambia (vasak-keyring#38).
    write_machine_sidecar(path);
    Ok(())
}

/// Replaces the database in one step, so an interrupted write can never leave a
/// truncated file behind — the database is the only copy of every stored
/// password, and a partial one decrypts to nothing.
///
/// The temporary file is created 0600 from the start rather than fixed up
/// afterwards, so the ciphertext is never briefly world-readable.
fn write_atomically(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    // Un temporal por archivo: `with_extension("tmp")` reemplaza lo que sigue al
    // último punto, así que `keyring.db.created` y `keyring.db.machine` caían en
    // el mismo `keyring.db.tmp` y dos escrituras a la vez se pisaban.
    let temp = {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
        path.with_file_name(format!("{}.tmp", name.as_deref().unwrap_or("keyring.db")))
    };

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temp)?;

    // fsync before the rename: without it the rename can land while the
    // contents are still in the page cache, and a power cut leaves an empty
    // file where the keyring used to be.
    let written = file.write_all(data).and_then(|_| file.sync_all());
    drop(file);

    let result = written.and_then(|_| std::fs::rename(&temp, path));

    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

/// Lee la base cifrada del disco, o devuelve `None` si todavía no hay archivo.
///
/// `None` es el caso normal de una máquina nueva. Cualquier otro error se
/// propaga, y esa distinción es deliberada: una base que **existe** pero de la
/// que no se puede leer no es una base vacía, y tratarla como si lo fuera haría
/// que el primer guardado escribiera encima de una base que nunca se abrió.
///
/// Antes de esto cada llamador preguntaba primero con `Path::exists` y después
/// leía. Son dos llamadas al sistema donde alcanza con una, la primera además
/// es bloqueante, y entre las dos queda una carrera: un archivo que aparece o
/// desaparece entre el `stat` y el `read` se pierde en silencio.
async fn leer_base(path: &std::path::Path) -> std::io::Result<Option<Vec<u8>>> {
    match tokio::fs::read(path).await {
        Ok(raw) => Ok(Some(raw)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

// ── shared state ──────────────────────────────────────────

struct SessionInfo {
    algorithm: String,
    /// `None` for a plain session; the AES-128 transport key for a DH one.
    shared_key: Option<Vec<u8>>,
    created: u64,
}

impl SessionInfo {
    /// Prepares a stored secret for delivery over this session, returning
    /// `(parameters, value)`.
    fn encode(&self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), zbus::fdo::Error> {
        match self.shared_key.as_deref() {
            None => Ok((Vec::new(), plaintext.to_vec())),
            Some(key) => session_crypto::encrypt(key, plaintext)
                .map_err(|e| dbus_err(format!("could not encrypt the secret: {e}"))),
        }
    }

    /// Recovers a secret a client sent over this session.
    ///
    /// Without this, secrets arrived encrypted and were stored verbatim while
    /// `GetSecret` encrypted them again on the way out — so anything written
    /// through a DH session came back as ciphertext of ciphertext.
    fn decode(&self, parameters: &[u8], value: Vec<u8>) -> Result<Vec<u8>, zbus::fdo::Error> {
        match self.shared_key.as_deref() {
            None => Ok(value),
            Some(key) => session_crypto::decrypt(key, parameters, &value)
                .map_err(|e| dbus_err(format!("could not decrypt the secret: {e}"))),
        }
    }
}

#[derive(Clone)]
pub struct ItemInfo {
    pub label: String,
    pub attributes: HashMap<String, String>,
    pub secret: Vec<u8>,
    pub content_type: String,
    pub created: u64,
    pub modified: u64,
}

struct CollectionInfo {
    label: String,
    locked: bool,
    items: Vec<String>,
    created: u64,
    modified: u64,
}

pub struct KeyringState {
    sessions: HashMap<String, SessionInfo>,
    collections: HashMap<String, CollectionInfo>,
    items: HashMap<String, ItemInfo>,
    // alias -> collection object path (e.g. "default" -> the login collection).
    aliases: HashMap<String, String>,
    next_session: u64,
    next_collection: u64,
    next_item: u64,
    /// Ejecutables que reemplazan al de una [`SchemaGuard`], por el `executable`
    /// de producción. Siempre vacío: sólo las pruebas lo llenan, para poder
    /// recorrer el camino que acepta con un binario que exista en la máquina que
    /// las corre.
    executable_overrides: HashMap<&'static str, String>,
}

impl KeyringState {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            collections: HashMap::new(),
            items: HashMap::new(),
            aliases: HashMap::new(),
            next_session: 0,
            next_collection: 0,
            next_item: 0,
            executable_overrides: HashMap::new(),
        }
    }

    /// El ejecutable que tiene que tener quien pasa `guard`. Ver
    /// `executable_overrides`.
    fn expected_executable(&self, guard: SchemaGuard) -> String {
        self.executable_overrides
            .get(guard.executable)
            .cloned()
            .unwrap_or_else(|| guard.executable.to_owned())
    }

    /// Reserves the next free item id.
    ///
    /// Every item path must go through this. Loading used to number items from
    /// `enumerate()` without advancing the counter, so the first secret stored
    /// after a restart was handed id 0 and silently overwrote the oldest loaded
    /// one — while `CreateItem` still returned success.
    fn take_item_id(&mut self) -> u64 {
        let id = self.next_item;
        self.next_item += 1;
        id
    }
}

// ── Secret D‑Bus struct ────────────────────────────────────

#[derive(Type, Serialize, Deserialize)]
pub struct SecretStruct {
    pub session: OwnedObjectPath,
    pub parameters: Vec<u8>,
    pub value: Vec<u8>,
    pub content_type: String,
}

// ── Session interface ─────────────────────────────────────

struct SessionInterface {
    state: Arc<Mutex<KeyringState>>,
    path: String,
}

#[interface(name = "org.freedesktop.Secret.Session")]
impl SessionInterface {
    async fn close(&mut self) -> Result<(), zbus::fdo::Error> {
        self.state.lock().await.sessions.remove(&self.path);
        Ok(())
    }
}

// ── Item interface ────────────────────────────────────────

struct ItemInterface {
    state: Arc<Mutex<KeyringState>>,
    conn: Connection,
    path: String,
}

#[interface(name = "org.freedesktop.Secret.Item")]
impl ItemInterface {
    /// El nombre del ítem. El del almacén lo dice (`Almacén local de VasakOS
    /// (<cuenta>)`), así que se describe sólo al sincronizador.
    #[zbus(property)]
    async fn label(
        &self,
        #[zbus(header)] cabecera: Option<zbus::message::Header<'_>>,
    ) -> Result<String, zbus::fdo::Error> {
        self.check_describe(cabecera.as_ref()).await?;
        self.state
            .lock()
            .await
            .items
            .get(&self.path)
            .map(|i| i.label.clone())
            .ok_or_else(|| dbus_err("item not found"))
    }

    /// Los atributos. Los del almacén son el mapa que hace falta para reemplazar
    /// su clave con `CreateItem` (Vasak-OS/vasak-keyring#30): se describen sólo
    /// al sincronizador.
    #[zbus(property)]
    async fn attributes(
        &self,
        #[zbus(header)] cabecera: Option<zbus::message::Header<'_>>,
    ) -> Result<HashMap<String, String>, zbus::fdo::Error> {
        self.check_describe(cabecera.as_ref()).await?;
        self.state
            .lock()
            .await
            .items
            .get(&self.path)
            .map(|i| i.attributes.clone())
            .ok_or_else(|| dbus_err("item not found"))
    }

    /// El estado de bloqueo. Un ítem protegido (y el del portal) no se lo dice a
    /// quien no pasa su puerta: `Locked`/`Created`/`Modified` eran el otro camino
    /// para saber que existe y cuándo cambió (#57). `check_describe` deja pasar a
    /// los ítems sin puerta —los del navegador los lee cualquiera, como pide la
    /// especificación— y usa un texto que no nombra el esquema.
    #[zbus(property)]
    async fn locked(
        &self,
        #[zbus(header)] cabecera: Option<zbus::message::Header<'_>>,
    ) -> Result<bool, zbus::fdo::Error> {
        self.check_describe(cabecera.as_ref()).await?;
        let state = self.state.lock().await;
        for col in state.collections.values() {
            if col.items.contains(&self.path) {
                return Ok(effectively_locked(col.locked));
            }
        }
        Ok(effectively_locked(false))
    }

    #[zbus(property)]
    async fn created(
        &self,
        #[zbus(header)] cabecera: Option<zbus::message::Header<'_>>,
    ) -> Result<u64, zbus::fdo::Error> {
        self.check_describe(cabecera.as_ref()).await?;
        self.state
            .lock()
            .await
            .items
            .get(&self.path)
            .map(|i| i.created)
            .ok_or_else(|| dbus_err("item not found"))
    }

    #[zbus(property)]
    async fn modified(
        &self,
        #[zbus(header)] cabecera: Option<zbus::message::Header<'_>>,
    ) -> Result<u64, zbus::fdo::Error> {
        self.check_describe(cabecera.as_ref()).await?;
        self.state
            .lock()
            .await
            .items
            .get(&self.path)
            .map(|i| i.modified)
            .ok_or_else(|| dbus_err("item not found"))
    }

    /// Returns the secret as a single struct argument.
    ///
    /// The one-element tuple is load-bearing: returning `SecretStruct` bare
    /// made zbus flatten it into four separate out-arguments (`oayays`), and
    /// libsecret rejected every reply as a signature mismatch against the
    /// `((oayays))` the spec declares.
    ///
    /// La colección bloqueada se avisa con el nombre del estándar
    /// ([`SecretError::IsLocked`]) y no con `Failed` y un texto: es lo que le
    /// dice a un cliente que tiene que **desbloquear** y reintentar, en vez de
    /// quedarse adivinando por el mensaje.
    async fn get_secret(
        &self,
        #[zbus(header)] cabecera: zbus::message::Header<'_>,
        session: OwnedObjectPath,
    ) -> Result<(SecretStruct,), SecretError> {
        // La identidad del emisor se resuelve **antes** del lock del estado, y
        // sólo si el ítem es del almacén. Son dos idas y vueltas al bus y una
        // lectura de `/proc`: hacerlas con el lock tomado deja a todos los demás
        // esperando a que un proceso ajeno conteste, y hacerlas para cualquier
        // ítem le cobra eso —y una línea de «se rechaza» en el diario— a cada
        // contraseña que lee el navegador.
        //
        // Entre las dos tomas del lock el ítem puede cambiar. Si pasa a ser
        // protegido por otra puerta que la que se pasó, se niega: falla cerrado.
        //
        // Un secreto del portal se niega antes que nada y sin ir al bus: no hay
        // nadie a quien preguntar por él (#33).
        let guard = {
            let state = self.state.lock().await;
            let item = state.items.get(&self.path);
            if item.is_some_and(is_portal_item) {
                return Err(SecretError::AccessDenied);
            }
            item.and_then(item_guard)
        };
        let autorizadas =
            authorized_guards(&self.conn, &cabecera, &self.state, guard.as_slice()).await;

        let state = self.state.lock().await;
        // Never release a secret from a locked collection.
        if state
            .collections
            .values()
            .any(|c| effectively_locked(c.locked) && c.items.contains(&self.path))
        {
            return Err(SecretError::IsLocked(COLLECTION_LOCKED_MESSAGE.into()));
        }
        let item = state
            .items
            .get(&self.path)
            .ok_or_else(|| dbus_err("item not found"))?;

        if !access_allowed(item, &autorizadas) {
            return Err(SecretError::AccessDenied);
        }

        let ses = state
            .sessions
            .get(session.as_str())
            .ok_or_else(|| dbus_err("session not found"))?;

        let (parameters, value) = ses.encode(&item.secret)?;

        Ok((SecretStruct {
            session: session.clone(),
            parameters,
            value,
            content_type: item.content_type.clone(),
        },))
    }

    async fn set_secret(
        &mut self,
        #[zbus(header)] cabecera: zbus::message::Header<'_>,
        secret: SecretStruct,
    ) -> Result<(), SecretError> {
        // Reemplazar el secreto del ítem del almacén es elegir la clave con la
        // que se abre la base. Se mira el ítem que **está**, no lo que llega, y
        // antes que si se puede escribir.
        //
        // Y el secreto de una aplicación, que no lo cambia nadie desde el bus:
        // era la forma de dejarla cifrando con una clave ajena (#33).
        if is_portal_path(&self.state, &self.path).await {
            return Err(SecretError::AccessDenied);
        }
        let guard = path_guard(&self.state, &self.path).await;
        let autorizadas =
            authorized_guards(&self.conn, &cabecera, &self.state, guard.as_slice()).await;
        if guard.as_slice().iter().any(|g| !autorizadas.contains(g)) {
            return Err(SecretError::AccessDenied);
        }
        escritura_bloqueada()?;

        let col_path = {
            let mut state = self.state.lock().await;

            // Segunda mirada, con el candado tomado (#56): la puerta del ítem que
            // está ahora tiene que seguir cubierta por lo que se autorizó. Hoy la
            // puerta no cambia entre las dos tomas del lock —`Attributes` no tiene
            // setter y las rutas no se reusan—, pero el día que lo tenga, esto es
            // lo que evita escribir con una autorización vieja. Falla cerrado,
            // igual que `get_secret`.
            match state.items.get(&self.path) {
                Some(item) if !access_allowed(item, &autorizadas) => {
                    return Err(SecretError::AccessDenied)
                }
                None => return Err(dbus_err("item not found").into()),
                _ => {}
            }

            let plaintext = state
                .sessions
                .get(secret.session.as_str())
                .ok_or_else(|| dbus_err("session not found"))?
                .decode(&secret.parameters, secret.value)?;

            match state.items.get_mut(&self.path) {
                Some(item) => {
                    item.secret = plaintext;
                    item.content_type = secret.content_type;
                    item.modified = now();
                }
                None => return Err(dbus_err("item not found").into()),
            }
            state
                .collections
                .iter()
                .find(|(_, c)| c.items.contains(&self.path))
                .map(|(cp, _)| cp.clone())
        };
        if let (Some(cp), Ok(item)) = (col_path, owned_path_try(&self.path)) {
            if let Ok(emitter) = SignalEmitter::new(&self.conn, cp.as_str()) {
                let _ = CollectionInterface::item_changed(&emitter, item).await;
            }
        }
        self.persist_all().await?;
        Ok(())
    }

    async fn delete(
        &mut self,
        #[zbus(header)] cabecera: zbus::message::Header<'_>,
    ) -> Result<OwnedObjectPath, zbus::fdo::Error> {
        // Borrar la clave del almacén deja la base sin quien la abra, y el
        // sincronizador crearía una nueva: es la misma sustitución por otro lado.
        // Con el secreto de una aplicación pasa igual, y ése no lo borra nadie.
        if is_portal_path(&self.state, &self.path).await {
            return Err(portal_denied());
        }
        let guard = path_guard(&self.state, &self.path).await;
        let autorizadas =
            authorized_guards(&self.conn, &cabecera, &self.state, guard.as_slice()).await;
        if guard.as_slice().iter().any(|g| !autorizadas.contains(g)) {
            return Err(zbus::fdo::Error::AccessDenied(
                "el ítem pertenece a un esquema protegido".into(),
            ));
        }

        let col_path = {
            let mut state = self.state.lock().await;
            // Segunda mirada con el candado tomado (#56): si la puerta del ítem
            // cambió entre el chequeo y acá y ya no está cubierta, no se borra.
            // Un ítem que no existe se borra igual (no-op), como antes.
            if let Some(item) = state.items.get(&self.path) {
                if !access_allowed(item, &autorizadas) {
                    return Err(zbus::fdo::Error::AccessDenied(
                        "el ítem pertenece a un esquema protegido".into(),
                    ));
                }
            }
            state.items.remove(&self.path);
            let mut owner = None;
            for (cp, col) in state.collections.iter_mut() {
                if col.items.contains(&self.path) {
                    col.items.retain(|p| p != &self.path);
                    owner = Some(cp.clone());
                }
            }
            owner
        };
        if let (Some(cp), Ok(item)) = (col_path, owned_path_try(&self.path)) {
            if let Ok(emitter) = SignalEmitter::new(&self.conn, cp.as_str()) {
                let _ = CollectionInterface::item_deleted(&emitter, item).await;
            }
        }
        self.persist_all().await?;
        Ok(owned_path("/"))
    }
}

impl ItemInterface {
    /// Si a quien pide se le puede describir este ítem (nombre y atributos).
    ///
    /// La cabecera es `Option` porque así la da zbus en una propiedad: un
    /// `Get` desde adentro del propio demonio no trae mensaje. Sin cabecera no
    /// se sabe quién pide, y para un ítem del almacén eso es un no.
    async fn check_describe(
        &self,
        cabecera: Option<&zbus::message::Header<'_>>,
    ) -> Result<(), zbus::fdo::Error> {
        // Un secreto del portal no se le describe a nadie, ni con cabecera.
        if is_portal_path(&self.state, &self.path).await {
            return Err(portal_denied());
        }
        let Some(guard) = path_guard(&self.state, &self.path).await else {
            return Ok(());
        };
        let autorizado = match cabecera {
            Some(cabecera) => passes_guards(&self.conn, cabecera, &self.state, &[guard]).await,
            None => false,
        };
        if autorizado {
            Ok(())
        } else {
            Err(zbus::fdo::Error::AccessDenied(
                "el ítem pertenece a un esquema protegido".into(),
            ))
        }
    }

    /// Persist the full in-memory item set to the encrypted DB. Used after
    /// mutations (set_secret/delete) so changes survive a daemon restart;
    /// no-ops if the keyring is locked (no master password in memory).
    async fn persist_all(&self) -> Result<(), zbus::fdo::Error> {
        let _turno = save_turn().lock().await;
        let items: Vec<ItemInfo> = {
            let state = self.state.lock().await;
            state.items.values().cloned().collect()
        };
        save_db(&items).map_err(dbus_err)
    }
}

// ── Collection interface ──────────────────────────────────

struct CollectionInterface {
    state: Arc<Mutex<KeyringState>>,
    conn: Connection,
    path: String,
    alias: String,
}

#[interface(name = "org.freedesktop.Secret.Collection")]
impl CollectionInterface {
    #[zbus(signal)]
    async fn item_created(emitter: &SignalEmitter<'_>, item: OwnedObjectPath) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn item_deleted(emitter: &SignalEmitter<'_>, item: OwnedObjectPath) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn item_changed(emitter: &SignalEmitter<'_>, item: OwnedObjectPath) -> zbus::Result<()>;

    #[zbus(property)]
    async fn label(&self) -> Result<String, zbus::fdo::Error> {
        self.state
            .lock()
            .await
            .collections
            .get(&self.path)
            .map(|c| c.label.clone())
            .ok_or_else(|| dbus_err("collection not found"))
    }

    #[zbus(property)]
    async fn locked(&self) -> Result<bool, zbus::fdo::Error> {
        self.state
            .lock()
            .await
            .collections
            .get(&self.path)
            .map(|c| effectively_locked(c.locked))
            .ok_or_else(|| dbus_err("collection not found"))
    }

    #[zbus(property)]
    async fn created(&self) -> Result<u64, zbus::fdo::Error> {
        self.state
            .lock()
            .await
            .collections
            .get(&self.path)
            .map(|c| c.created)
            .ok_or_else(|| dbus_err("collection not found"))
    }

    #[zbus(property)]
    async fn modified(&self) -> Result<u64, zbus::fdo::Error> {
        self.state
            .lock()
            .await
            .collections
            .get(&self.path)
            .map(|c| c.modified)
            .ok_or_else(|| dbus_err("collection not found"))
    }

    /// Los ítems de la colección, sin los secretos del portal: para el bus no
    /// existen (#33). Y los de un esquema protegido aparecen sólo para quien
    /// pasa su puerta, igual que en `SearchItems`: la propiedad `Items` era el
    /// otro camino que los enumeraba para cualquiera (#57). Sin cabecera —un
    /// `Get` desde adentro del propio demonio— no se pasa ninguna puerta, así que
    /// los protegidos no se listan: falla cerrado.
    #[zbus(property)]
    async fn items(
        &self,
        #[zbus(header)] cabecera: Option<zbus::message::Header<'_>>,
    ) -> Vec<OwnedObjectPath> {
        let encontrados: Vec<(String, Option<SchemaGuard>)> = {
            let state = self.state.lock().await;
            state
                .collections
                .get(&self.path)
                .map(|col| {
                    col.items
                        .iter()
                        .filter_map(|ip| {
                            let item = state.items.get(ip)?;
                            if is_portal_item(item) {
                                return None;
                            }
                            Some((ip.clone(), item_guard(item)))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let guards: Vec<SchemaGuard> = encontrados.iter().filter_map(|(_, g)| *g).collect();
        let autorizadas = match &cabecera {
            Some(cabecera) => authorized_guards(&self.conn, cabecera, &self.state, &guards).await,
            None => Vec::new(),
        };
        encontrados
            .into_iter()
            .filter(|(_, guard)| guard.is_none_or(|g| autorizadas.contains(&g)))
            .filter_map(|(ip, _)| owned_path_try(&ip).ok())
            .collect()
    }

    // Per the Secret Service spec, Collection.SearchItems returns a single
    // array of matching items (unlike Service.SearchItems, which splits them
    // into unlocked/locked).
    ///
    /// Los ítems del almacén aparecen sólo para el sincronizador. Para los
    /// demás no existen: con `{}` esto devolvía todos los ítems de la colección,
    /// y era el primer paso para reemplazar la clave del almacén
    /// (Vasak-OS/vasak-keyring#30).
    async fn search_items(
        &self,
        #[zbus(header)] cabecera: zbus::message::Header<'_>,
        attributes: HashMap<String, String>,
    ) -> Result<Vec<OwnedObjectPath>, zbus::fdo::Error> {
        let encontrados: Vec<(String, Option<SchemaGuard>)> = {
            let state = self.state.lock().await;
            state
                .collections
                .get(&self.path)
                .map(|col| {
                    col.items
                        .iter()
                        .filter_map(|ip| {
                            let item = state.items.get(ip)?;
                            // Los del portal, para nadie: ni se cuentan para
                            // decidir si hay que preguntarle al bus.
                            if is_portal_item(item) {
                                return None;
                            }
                            coincide(item, &attributes).then(|| (ip.clone(), item_guard(item)))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };

        let guards: Vec<SchemaGuard> = encontrados.iter().filter_map(|(_, g)| *g).collect();
        let autorizadas = authorized_guards(&self.conn, &cabecera, &self.state, &guards).await;

        Ok(encontrados
            .into_iter()
            .filter(|(_, guard)| guard.is_none_or(|g| autorizadas.contains(&g)))
            .map(|(ip, _)| owned_path_try(&ip).unwrap_or_else(|_| owned_path("/")))
            .collect())
    }

    ///
    /// Un ítem con el esquema del almacén lo crea sólo el sincronizador. El
    /// esquema es un espacio de nombres del demonio, no de quien llama: con
    /// `replace`, un proceso cualquiera borraba la clave del almacén y ponía una
    /// que eligió él, y sin `replace` plantaba otra que el sincronizador podía
    /// encontrar primero (Vasak-OS/vasak-keyring#29). Se rechaza el pedido
    /// entero, no sólo el `replace`.
    async fn create_item(
        &mut self,
        #[zbus(header)] cabecera: zbus::message::Header<'_>,
        properties: HashMap<String, Value<'_>>,
        secret: SecretStruct,
        replace: bool,
    ) -> Result<(OwnedObjectPath, OwnedObjectPath), SecretError> {
        let label = properties
            .get("org.freedesktop.Secret.Item.Label")
            .and_then(value_to_string)
            .unwrap_or_else(|| "Unnamed".to_string());

        let attributes = properties
            .get("org.freedesktop.Secret.Item.Attributes")
            .and_then(value_to_attrmap)
            .unwrap_or_default();

        // El esquema del portal —o la marca con la que el demonio firma sus
        // secretos— no lo crea nadie desde el bus, con `replace` o sin él: sin
        // `replace` se plantaba el secreto de una aplicación antes de que lo
        // pidiera, y con `replace` se le cambiaba el que tenía (#33). Va antes
        // que todo y sin preguntarle nada al bus: no hay a quién.
        if is_portal_attributes(&attributes) {
            eprintln!(
                "vasak-keyring: se rechaza un CreateItem de {} con el esquema del portal",
                cabecera
                    .sender()
                    .map(|s| s.as_str().to_owned())
                    .unwrap_or_else(|| "un emisor desconocido".into())
            );
            return Err(SecretError::AccessDenied);
        }

        // Quién pide, antes que si se puede escribir: a quien no puede tocar el
        // almacén no le importa si el llavero está abierto.
        let guard = attributes_guard(&attributes);
        if !passes_guards(&self.conn, &cabecera, &self.state, guard.as_slice()).await {
            return Err(SecretError::AccessDenied);
        }
        escritura_bloqueada()?;

        let mut state = self.state.lock().await;

        // Decrypt before anything else: a client that opened a DH session sends
        // ciphertext, and storing that verbatim would corrupt the item.
        let plaintext = state
            .sessions
            .get(secret.session.as_str())
            .ok_or_else(|| dbus_err("session not found"))?
            .decode(&secret.parameters, secret.value)?;

        if replace {
            let existing: Vec<String> = {
                let col = state
                    .collections
                    .get(&self.path)
                    .ok_or_else(|| dbus_err("collection not found"))?;
                col.items
                    .iter()
                    .filter(|ip| {
                        // Un secreto del portal nunca se reemplaza, aunque los
                        // atributos coincidan: la puerta de arriba ya lo impide,
                        // y esto es la segunda mirada, con el candado tomado.
                        state.items.get(*ip).is_some_and(|item| {
                            item.attributes == attributes && !is_portal_item(item)
                        })
                    })
                    .cloned()
                    .collect()
            };
            for ip in &existing {
                state.items.remove(ip);
            }
            if let Some(col) = state.collections.get_mut(&self.path) {
                col.items.retain(|p| !existing.contains(p));
            }
        }

        let item_path = format!("{}/items/{}", self.path, state.take_item_id());

        let info = ItemInfo {
            label,
            attributes,
            secret: plaintext,
            content_type: secret.content_type,
            created: now(),
            modified: now(),
        };
        state.items.insert(item_path.clone(), info);

        if let Some(col) = state.collections.get_mut(&self.path) {
            col.items.push(item_path.clone());
            col.modified = now();
        }

        // Register item interface
        let owned = owned_path_try(&item_path)?;
        drop(state);

        let iface = ItemInterface {
            state: self.state.clone(),
            conn: self.conn.clone(),
            path: item_path.clone(),
        };
        self.conn
            .object_server()
            .at(item_path.clone(), iface)
            .await
            .map(|_| ())
            .map_err(|e| dbus_err(format!("{e}")))?;

        self.persist().await?;

        if let Ok(emitter) = SignalEmitter::new(&self.conn, self.path.as_str()) {
            let _ = CollectionInterface::item_created(&emitter, owned.clone()).await;
        }

        Ok((owned, owned_path("/")))
    }

    ///
    /// Una colección que guarda ítems de esquemas protegidos la borra sólo
    /// quien pasa las puertas de **todos** ellos: borrarla se lleva esas claves
    /// con todo lo demás, y es la misma sustitución que `Item.Delete` por un
    /// camino más ancho.
    async fn delete(
        &mut self,
        #[zbus(header)] cabecera: zbus::message::Header<'_>,
    ) -> Result<OwnedObjectPath, zbus::fdo::Error> {
        let negado = || {
            zbus::fdo::Error::AccessDenied(
                "la colección guarda ítems de un esquema protegido".into(),
            )
        };
        // Una colección con secretos del portal no la borra nadie: se llevaría
        // el de cada aplicación, que al volver a pedirlo recibiría uno nuevo y
        // perdería todo lo que había cifrado (#33).
        let negado_portal = || {
            zbus::fdo::Error::AccessDenied(
                "la colección guarda secretos del portal, que sólo usa el llavero".into(),
            )
        };
        let (guards, del_portal) = {
            let state = self.state.lock().await;
            (
                collection_guards(&state, &self.path),
                holds_portal_items(&state, &self.path),
            )
        };
        if del_portal {
            return Err(negado_portal());
        }
        let autorizado = passes_guards(&self.conn, &cabecera, &self.state, &guards).await;
        if !autorizado {
            return Err(negado());
        }

        let orphaned_aliases: Vec<String>;
        let removed_items: Vec<String>;
        {
            let mut state = self.state.lock().await;
            // Se vuelve a mirar con el candado que borra: mientras la puerta iba
            // al bus, un autorizado pudo haber guardado su clave acá. Si la
            // colección pasó a tener un ítem cuya puerta no se consultó, falla
            // cerrado.
            if collection_guards(&state, &self.path)
                .iter()
                .any(|guard| !guards.contains(guard))
            {
                return Err(negado());
            }
            // Lo mismo con el portal: mientras la puerta iba al bus, una
            // aplicación pudo haber pedido su secreto por primera vez.
            if holds_portal_items(&state, &self.path) {
                return Err(negado_portal());
            }
            removed_items = match state.collections.remove(&self.path) {
                Some(col) => col.items,
                None => Vec::new(),
            };
            for ip in &removed_items {
                state.items.remove(ip);
            }
            // Drop any aliases (e.g. "default") that pointed at this collection.
            orphaned_aliases = state
                .aliases
                .iter()
                .filter(|(_, v)| *v == &self.path)
                .map(|(k, _)| k.clone())
                .collect();
            state.aliases.retain(|_, v| v != &self.path);
        }

        // Take the objects off the bus too. Leaving them registered would let a
        // client keep calling into a collection that no longer exists.
        let server = self.conn.object_server();
        for ip in &removed_items {
            let _ = server.remove::<ItemInterface, _>(ip.as_str()).await;
        }
        for alias in &orphaned_aliases {
            let _ = server
                .remove::<CollectionInterface, _>(ServiceInterface::alias_path(alias).as_str())
                .await;
        }

        if let Ok(item) = owned_path_try(&self.path) {
            if let Ok(emitter) = SignalEmitter::new(&self.conn, "/org/freedesktop/secrets") {
                let _ = ServiceInterface::collection_deleted(&emitter, item).await;
            }
        }
        Ok(owned_path("/"))
    }
}

impl CollectionInterface {
    /// Writes the whole keyring, not just this collection.
    ///
    /// The database is a single flat item list, so saving only this
    /// collection's items used to erase every other collection's secrets from
    /// disk the moment an item was added here — the loss only became visible
    /// after the next restart.
    async fn persist(&self) -> Result<(), zbus::fdo::Error> {
        let _turno = save_turn().lock().await;
        let items: Vec<ItemInfo> = {
            let state = self.state.lock().await;
            state.items.values().cloned().collect()
        };
        save_db(&items).map_err(dbus_err)
    }
}

// ── El aviso de que `Locked` cambió ────────────────────────

/// Emite `PropertiesChanged` de `Locked` para una colección y para los ítems que
/// tiene, con el valor **actual** de la propiedad.
///
/// No es específico de un sentido: bloquear y desbloquear se avisan igual, y por
/// eso el nombre no dice ninguno de los dos. Lo que se emite es la propiedad
/// releída del estado, así que un cliente que recibe el aviso tiene que volver
/// a leerla —que es lo que hacen todos— en vez de interpretar el aviso.
///
/// Vive afuera del `#[interface]` a propósito: es un helper interno, no algo
/// para exponer en el bus. Los fallos se ignoran porque el llavero ya quedó
/// como tenía que quedar cuando esto se llama, y un cliente que pierde la señal
/// igual lee bien la propiedad después; lo que no puede es decidir si usar el
/// llavero a ciegas.
///
/// **El candado del estado tiene que estar soltado cuando se llama.** Tanto
/// `object_server().interface()` como el envío son `await` sobre el bus, que
/// puede tardar lo que quiera, y `KeyringState` está detrás de un
/// `tokio::Mutex` del que dependen todas las propiedades y todos los métodos
/// del demonio: emitir con el candado tomado puede dejarlo entero sin
/// contestar.
async fn announce_locked_changed(conn: &Connection, coll_path: &str, item_paths: &[String]) {
    let server = conn.object_server();

    if let Ok(iface) = server.interface::<_, CollectionInterface>(coll_path).await {
        let _ = iface
            .get()
            .await
            .locked_changed(iface.signal_emitter())
            .await;
    }

    for ip in item_paths {
        if let Ok(iface) = server.interface::<_, ItemInterface>(ip.as_str()).await {
            let _ = iface
                .get()
                .await
                .locked_changed(iface.signal_emitter())
                .await;
        }
    }
}

/// Lo que hay que sembrar en una colección recién registrada.
struct DiskLoad {
    items: Vec<ItemInfo>,
    /// Hay una base en el disco y esta sesión no la pudo descifrar.
    ///
    /// No es un fallo —así arranca una sesión nueva, con la contraseña todavía
    /// sin llegar— pero sí es lo que impide guardar: lo que hay en memoria no es
    /// el contenido de esa base, y escribirlo la dejaría vacía.
    undecrypted: bool,
}

impl DiskLoad {
    /// La carga de una máquina sin llavero, o la de una base que no hay.
    fn empty() -> Self {
        Self {
            items: Vec::new(),
            undecrypted: false,
        }
    }
}

/// Las entradas con las que se siembra una colección recién creada.
///
/// Son tres las situaciones en que puede estar la base, y se distinguen a
/// propósito porque dos de ellas se parecían y costaban datos:
///
/// - **Todavía no hay base**: una máquina nueva. Se sigue con una lista vacía y
///   no es un fallo, así que un llavero nuevo se puede abrir.
/// - **Hay base y se puede leer**: se descifra con la contraseña maestra que hay
///   en memoria.
/// - **Hay base y no se puede leer**: el error sube. Antes el `Err` se lo
///   comía el `if let Ok(...)` de quien llamaba, la colección se registraba
///   abierta y sin entradas, y el primer guardado escribía encima de la base
///   que la persona tenía y que nadie había abierto todavía.
///
/// Que el **descifrado** falle sí es normal y no corta nada, y es distinto de
/// una lectura fallida: la base del disco está escrita con una contraseña y la
/// de esta sesión todavía no llegó, así que la colección queda vacía y `aplicar`
/// la carga cuando la contraseña llega por el módulo de PAM o por el diálogo.
///
/// Pero vacío no es lo mismo que «se sabe que está vacío», y esa diferencia es la
/// que se perdía: con una lista vacía en memoria y una base llena en el disco,
/// el primer guardado de la sesión escribía esa lista vacía por encima. Por eso
/// el tercer caso sale marcado en `undecrypted` y no como una lista vacía
/// cualquiera, y quien siembra lo convierte en un bloqueo de escritura.
///
/// `password` va por parámetro y no se lee acá adentro porque las dos
/// situaciones —no llegó ninguna, o llegó una que no abre— tienen que poder
/// provocarse por separado en las pruebas.
async fn items_from_disk(
    db_path: &std::path::Path,
    password: Option<&str>,
) -> Result<DiskLoad, zbus::fdo::Error> {
    let raw = match leer_base(db_path).await {
        Ok(Some(raw)) => raw,
        Ok(None) => return Ok(DiskLoad::empty()),
        Err(e) => {
            return Err(dbus_err(format!(
                "no se pudo leer la base del llavero: {e}"
            )));
        }
    };

    let mut loaded: Vec<ItemInfo> = Vec::new();

    let Some(pwd) = password else {
        // Lo normal al arrancar: la contraseña llega después, al
        // iniciar sesión. Se dice en tono informativo y no como
        // un fallo, que es como se leía en el diario de cada
        // arranque mientras el problema real estaba en otra parte.
        println!(
            "[vasak-keyring] hay una base en disco; \
             esperando la contraseña del inicio de sesión"
        );
        return Ok(DiskLoad {
            items: loaded,
            undecrypted: false,
        });
    };

    match crypto::decrypt_database(&raw, pwd) {
        Ok(db) => {
            let items = &db.items;
            for si in items {
                loaded.push(ItemInfo {
                    label: si.label.clone(),
                    attributes: trusted_attributes(&si.attributes, db.format),
                    secret: si.secret.clone(),
                    content_type: "text/plain".into(),
                    created: now(),
                    modified: now(),
                });
            }
            Ok(DiskLoad {
                items: loaded,
                undecrypted: false,
            })
        }
        Err(e) => {
            // El mensaje va al diario como hasta ahora, pero la lista vacía ya no
            // sale de acá como si fuera la base: sale marcada, y `seed_items` la
            // convierte en un bloqueo de escritura.
            eprintln!("[vasak-keyring] cannot decrypt keyring.db: {e}");
            Ok(DiskLoad {
                items: Vec::new(),
                undecrypted: true,
            })
        }
    }
}

/// Saca las entradas a sembrar y, si la base del disco no se pudo descifrar,
/// deja la escritura bloqueada.
///
/// Vive acá y no dentro de `items_from_disk` para que la decisión se pueda
/// probar sin un bus: `spawn_collection` necesita una conexión para registrar
/// los objetos, y lo que hay que comprobar es que una base sin descifrar frena la
/// escritura.
fn seed_items(carga: DiskLoad) -> Vec<ItemInfo> {
    if carga.undecrypted {
        block_writes();
    }
    carga.items
}

/// Abre la base de `path` con `password` y la adopta como contraseña maestra de
/// la sesión.
///
/// Las tres respuestas significan tres cosas distintas, y por eso no se funden en
/// un `bool`:
///
/// - `Ok(Some(db))`: la contraseña abre la base —o no hay base y ésa va a ser la
///   maestra de la que se cree—. Queda en memoria y se borra el registro de
///   intentos fallidos.
/// - `Ok(None)`: la contraseña no abre la base que hay. No se adopta y cuenta como
///   intento fallido. Es lo que el diálogo y el módulo de PAM leen como «no es
///   la contraseña».
/// - `Err`: la base ni siquiera se pudo leer. No se adopta nada.
///
/// **Acá no se levanta el bloqueo de escritura**, y es deliberado: en el momento
/// en que esta función vuelve, lo que hay en memoria todavía es la lista de antes
/// —vacía, si es el caso que hace falta cuidar—, así que dejarlo escribiendo acá
/// abre la ventana que `reload_collection` cierra. El que sabe cuándo la lista
/// pasó a ser el contenido del disco es el que la carga, y levanta el bloqueo
/// ahí.
///
/// Va con la ruta por parámetro y separada de `aplicar` porque lo que decide acá
/// no necesita el bus —`aplicar` sólo usa la conexión para registrar los objetos
/// en el— y porque es el único lugar del demonio donde una contraseña abre una
/// base: si la decisión de levantar el bloqueo viviera repartida en dos funciones,
/// volvería a ser cierto que basta con tener cualquier contraseña en memoria para
/// escribir por encima de la base de la persona.
async fn adopt_password(
    path: &std::path::Path,
    password: &str,
) -> Result<Option<crypto::KeyringDatabase>, String> {
    let db = match leer_base(path).await {
        Ok(Some(raw)) => match crypto::decrypt_database(&raw, password) {
            Ok(db) => db,
            Err(_) => {
                note_failed_unlock();
                return Ok(None);
            }
        },
        // Todavía no hay archivo: máquina nueva, y la contraseña que acaba de
        // llegar es la maestra de la base que se va a crear.
        Ok(None) => crypto::KeyringDatabase {
            format: PORTAL_NAMESPACE_FORMAT,
            items: vec![],
        },
        Err(e) => return Err(e.to_string()),
    };

    set_master_password(password);
    note_successful_unlock();

    Ok(Some(db))
}

/// Reemplaza el contenido de la colección del login por el de la base recién
/// abierta, y levanta el bloqueo de escritura.
///
/// Devuelve las rutas de los items que quedaron y las que se fueron, que el
/// llamador usa para registrar y retirar los objetos en el bus.
///
/// El bloqueo se levanta **adentro** del candado del estado, después de que la
/// colección quedó cargada, y ése es el punto de todo el asunto: desde ese
/// momento «ya se puede guardar» y «lo que hay en memoria es el contenido del
/// disco» son la misma cosa para cualquiera que venga después. El candado del
/// estado sirve porque es el mismo que toma cada camino que guarda —todos
/// fotografían la lista completa de entradas y recién después escriben—, así que
/// un `CreateItem` que ya pasó `ensure_unlocked` y está esperando este candado no
/// puede fotografiar la lista vieja: para cuando lo tome, la lista ya es la
/// nueva.
///
/// Levantarlo antes —al volver de `adopt_password`, que es donde estaba— abría una
/// ventana entre las dos cosas, y en ella la lista en memoria seguía siendo la
/// de antes: vacía en el caso que importa, que es una base que esta sesión no
/// pudo descifrar. Un `CreateItem` que entrara en esa ventana pasaba
/// `ensure_unlocked`, tomaba la foto de una lista vacía y la guardaba encima de
/// la base de la persona. La pérdida no se veía hasta el reinicio siguiente, con
/// el archivo ya pisado y sin forma de saber qué se perdió.
async fn reload_collection(
    state: &Arc<Mutex<KeyringState>>,
    coll_path: &str,
    db: &crypto::KeyringDatabase,
) -> (Vec<String>, Vec<String>) {
    let mut item_paths: Vec<String> = Vec::new();
    let mut state = state.lock().await;

    if !state.collections.contains_key(coll_path) {
        state.collections.insert(
            coll_path.to_string(),
            CollectionInfo {
                label: "Default collection".into(),
                locked: false,
                items: vec![],
                created: now(),
                modified: now(),
            },
        );
    }

    // Unlocking reloads the collection from disk, so whatever it held
    // before is replaced. Item ids are never reused now, so the old
    // paths have to be dropped explicitly or they linger on the bus as
    // duplicates that no longer belong to any collection.
    let stale_paths: Vec<String> = state
        .collections
        .get(coll_path)
        .map(|col| col.items.clone())
        .unwrap_or_default();
    for ip in &stale_paths {
        state.items.remove(ip);
    }

    for si in db.items.iter() {
        let ip = format!("{coll_path}/items/{}", state.take_item_id());
        let info = ItemInfo {
            label: si.label.clone(),
            attributes: trusted_attributes(&si.attributes, db.format),
            secret: si.secret.clone(),
            content_type: "text/plain".into(),
            created: now(),
            modified: now(),
        };
        state.items.insert(ip.clone(), info);
        item_paths.push(ip);
    }

    if let Some(col) = state.collections.get_mut(coll_path) {
        col.items = item_paths.clone();
    }

    // Todo lo de arriba es invisible para quien vaya a leer la lista de entradas:
    // el candado no se suelta hasta acá, y para entonces la lista ya es la del
    // disco.
    unblock_writes();

    (item_paths, stale_paths)
}

// ── Service (root) interface ───────────────────────────────

pub struct ServiceInterface {
    state: Arc<Mutex<KeyringState>>,
    conn: Connection,
}

impl ServiceInterface {
    pub fn new(conn: Connection, state: Arc<Mutex<KeyringState>>) -> Self {
        Self { state, conn }
    }

    pub fn new_default(conn: Connection) -> Self {
        Self::new(conn, Arc::new(Mutex::new(KeyringState::new())))
    }

    pub async fn register_default_collection(&self) -> Result<(), zbus::fdo::Error> {
        self.spawn_collection(
            "/org/freedesktop/secrets/collection/login",
            "login",
            "Default collection",
            default_collection_created(),
        )
        .await
    }

    /// Object path an alias is addressed by, per the Secret Service spec.
    fn alias_path(alias: &str) -> String {
        format!("/org/freedesktop/secrets/aliases/{alias}")
    }

    /// Publishes a collection at its alias path as well as its real one.
    ///
    /// libsecret does not call `ReadAlias` to find the default keyring: it
    /// addresses `/org/freedesktop/secrets/aliases/default` directly. With
    /// nothing served there, every store and lookup failed outright with
    /// `Unknown object '/org/freedesktop/secrets/aliases/default'` — so
    /// `secret-tool`, and every app using the `keyring` crate, could not use
    /// the keyring at all.
    ///
    /// The interface keeps pointing at the collection's real path, so items
    /// created through the alias land in the collection itself and signals are
    /// emitted on the canonical path.
    async fn publish_alias(
        &self,
        alias: &str,
        collection_path: &str,
    ) -> Result<(), zbus::fdo::Error> {
        let iface = CollectionInterface {
            state: self.state.clone(),
            conn: self.conn.clone(),
            path: collection_path.to_string(),
            alias: alias.to_string(),
        };
        self.conn
            .object_server()
            .at(Self::alias_path(alias), iface)
            .await
            .map(|_| ())
            .map_err(|e| dbus_err(format!("{e}")))
    }

    /// The object a client is told to prompt on when an unlock cannot happen
    /// right away, or "/" when asking would be a bad idea.
    ///
    /// It is a bad idea when there is no database on disk yet: whatever is typed
    /// would become the master password of a brand new keyring, and a typo there
    /// creates one that the login password will never open again. The first
    /// unlock has to come from the login, where the password is not typed into a
    /// dialog but already known to be the account's.
    async fn spawn_unlock_prompt(&self, objects: Vec<OwnedObjectPath>) -> OwnedObjectPath {
        if !keyring_path().map(|p| p.exists()).unwrap_or(false) {
            return owned_path("/");
        }

        static NEXT_PROMPT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT_PROMPT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = format!("/org/freedesktop/secrets/prompt/u{id}");

        let iface = PromptInterface {
            conn: self.conn.clone(),
            path: path.clone(),
            objects,
        };

        match self.conn.object_server().at(path.as_str(), iface).await {
            Ok(_) => owned_path(&path),
            // Without an object to prompt on, "/" at least tells the client the
            // truth: nothing was unlocked and nothing is going to ask.
            Err(_) => owned_path("/"),
        }
    }

    async fn spawn_collection(
        &self,
        path: &str,
        alias: &str,
        label: &str,
        created: u64,
    ) -> Result<(), zbus::fdo::Error> {
        // Las entradas las decide `items_from_disk`, y su error sube por el `?`:
        // registrar la colección abierta y vacía porque la base no se pudo leer
        // es lo que terminaba escribiendo encima de la base de la persona.
        let pwd = master_password();
        let carga = match keyring_path() {
            Some(db_path) => items_from_disk(&db_path, pwd.as_deref().map(String::as_str)).await?,
            None => DiskLoad::empty(),
        };
        // Y si la base existe pero no la abrió ninguna contraseña, la colección se
        // registra igual —eso es lo normal, la contraseña llega al iniciar sesión—
        // pero sembrarla deja la escritura bloqueada: sin ese paso, una lista
        // vacía en memoria se confundía con una base vacía en el disco.
        let loaded: Vec<ItemInfo> = seed_items(carga);

        let mut state = self.state.lock().await;
        let col_info = CollectionInfo {
            label: label.to_string(),
            locked: false,
            items: vec![],
            created,
            modified: now(),
        };
        // Las entradas se arman **antes** de insertar la colección, así se
        // inserta ya completa.
        //
        // Estaba al revés —insertar, llenar, y volver a buscarla con
        // `get_mut().unwrap()`— para sortear el préstamo mutable de
        // `take_item_id()`. Correcto, pero el `unwrap` dependía de que las dos
        // partes usaran la misma clave: cualquier cambio en el medio lo
        // convertía en un panic dentro del demonio del llavero.
        let mut item_paths = Vec::new();
        for si in loaded {
            let ip = format!("{path}/items/{}", state.take_item_id());
            state.items.insert(ip.clone(), si);
            item_paths.push(ip);
        }

        let col_info = CollectionInfo {
            items: item_paths.clone(),
            ..col_info
        };
        state.collections.insert(path.to_string(), col_info);
        state.aliases.insert(alias.to_string(), path.to_string());
        // The login collection is the default keyring; libsecret resolves the
        // "default" alias when storing/looking up passwords.
        if alias == "login" {
            state
                .aliases
                .insert("default".to_string(), path.to_string());
        }

        // Register item interfaces. Los secretos del portal no: para el bus no
        // existen (#33).
        for ip in &published_paths(&state, &item_paths) {
            let iface = ItemInterface {
                state: self.state.clone(),
                conn: self.conn.clone(),
                path: ip.clone(),
            };
            self.conn
                .object_server()
                .at(ip.clone(), iface)
                .await
                .map(|_| ())
                .map_err(|e| dbus_err(format!("{e}")))?;
        }

        // Register collection interface
        let iface = CollectionInterface {
            state: self.state.clone(),
            conn: self.conn.clone(),
            path: path.to_string(),
            alias: alias.to_string(),
        };
        self.conn
            .object_server()
            .at(path.to_string(), iface)
            .await
            .map(|_| ())
            .map_err(|e| dbus_err(format!("{e}")))?;

        self.publish_alias(alias, path).await?;
        if alias == "login" {
            self.publish_alias("default", path).await?;
        }
        Ok(())
    }
}

#[interface(name = "org.freedesktop.Secret.Service")]
impl ServiceInterface {
    #[zbus(signal)]
    async fn collection_created(
        emitter: &SignalEmitter<'_>,
        collection: OwnedObjectPath,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn collection_deleted(
        emitter: &SignalEmitter<'_>,
        collection: OwnedObjectPath,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn collection_changed(
        emitter: &SignalEmitter<'_>,
        collection: OwnedObjectPath,
    ) -> zbus::Result<()>;

    #[zbus(property)]
    async fn collections(&self) -> Vec<OwnedObjectPath> {
        let state = self.state.lock().await;
        state
            .collections
            .keys()
            .filter_map(|p| owned_path_try(p).ok())
            .collect()
    }

    async fn open_session(
        &mut self,
        algorithm: &str,
        input: Value<'_>,
    ) -> Result<(OwnedValue, OwnedObjectPath), zbus::fdo::Error> {
        // `output` is the server's DH public value, or an empty array for a
        // plain session.
        let (shared_key, output) = match algorithm {
            session_crypto::PLAIN_ALGORITHM => (None, Vec::new()),

            session_crypto::DH_ALGORITHM => {
                let client_public = extract_bytes(&input)?;
                let dh = session_crypto::negotiate(&client_public)
                    .map_err(zbus::fdo::Error::InvalidArgs)?;
                (Some(dh.session_key), dh.server_public)
            }

            // Clients try the algorithms they support in order and fall back on
            // this error, so it has to be NotSupported: Failed reads as "the
            // keyring is broken" and they give up instead of retrying plain.
            other => {
                return Err(zbus::fdo::Error::NotSupported(format!(
                    "unsupported algorithm: {other}"
                )))
            }
        };

        let path = {
            let mut state = self.state.lock().await;
            let id = state.next_session;
            state.next_session += 1;
            let path = format!("/org/freedesktop/secrets/session/s{id}");

            state.sessions.insert(
                path.clone(),
                SessionInfo {
                    algorithm: algorithm.to_string(),
                    shared_key,
                    created: now(),
                },
            );
            path
        };

        let iface = SessionInterface {
            state: self.state.clone(),
            path: path.clone(),
        };
        self.conn
            .object_server()
            .at(path.clone(), iface)
            .await
            .map(|_| ())
            .map_err(|e| dbus_err(format!("{e}")))?;

        Ok((u8_array_value(output), owned_path_try(&path)?))
    }

    async fn create_collection(
        &mut self,
        properties: HashMap<String, Value<'_>>,
        alias: &str,
    ) -> Result<(OwnedObjectPath, OwnedObjectPath), zbus::fdo::Error> {
        {
            let state = self.state.lock().await;
            let p = format!("/org/freedesktop/secrets/collection/{alias}");
            if state.collections.contains_key(&p) {
                return Ok((owned_path_try(&p)?, owned_path("/")));
            }
        }

        let label = properties
            .get("org.freedesktop.Secret.Collection.Label")
            .and_then(value_to_string)
            .unwrap_or_else(|| alias.to_string());

        let path = format!("/org/freedesktop/secrets/collection/{alias}");
        self.spawn_collection(&path, alias, &label, now()).await?;

        let owned = owned_path_try(&path)?;
        if let Ok(emitter) = SignalEmitter::new(&self.conn, "/org/freedesktop/secrets") {
            let _ = ServiceInterface::collection_created(&emitter, owned.clone()).await;
        }
        Ok((owned, owned_path("/")))
    }

    /// Los ítems del almacén aparecen sólo para el sincronizador; ver
    /// `Collection.SearchItems`.
    async fn search_items(
        &self,
        #[zbus(header)] cabecera: zbus::message::Header<'_>,
        attributes: HashMap<String, String>,
    ) -> Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>), zbus::fdo::Error> {
        // (ruta, bloqueado, puerta)
        let encontrados: Vec<(String, bool, Option<SchemaGuard>)> = {
            let state = self.state.lock().await;
            state
                .collections
                .values()
                .flat_map(|col| {
                    col.items.iter().filter_map(|ip| {
                        let item = state.items.get(ip)?;
                        if is_portal_item(item) {
                            return None;
                        }
                        coincide(item, &attributes)
                            .then(|| (ip.clone(), effectively_locked(col.locked), item_guard(item)))
                    })
                })
                .collect()
        };

        let guards: Vec<SchemaGuard> = encontrados.iter().filter_map(|(_, _, g)| *g).collect();
        let autorizadas = authorized_guards(&self.conn, &cabecera, &self.state, &guards).await;

        let mut unlocked = Vec::new();
        let mut locked = Vec::new();
        for (ip, bloqueado, guard) in encontrados {
            if guard.is_some_and(|g| !autorizadas.contains(&g)) {
                continue;
            }
            let o = owned_path_try(&ip).unwrap_or_else(|_| owned_path("/"));
            if bloqueado {
                locked.push(o)
            } else {
                unlocked.push(o)
            }
        }
        Ok((unlocked, locked))
    }

    async fn read_alias(&self, alias: &str) -> Result<OwnedObjectPath, zbus::fdo::Error> {
        let state = self.state.lock().await;
        if let Some(path) = state.aliases.get(alias) {
            return owned_path_try(path);
        }
        // Fall back to the path convention for collections without an alias.
        let p = format!("/org/freedesktop/secrets/collection/{alias}");
        if state.collections.contains_key(&p) {
            owned_path_try(&p)
        } else {
            Ok(owned_path("/"))
        }
    }

    async fn set_alias(
        &mut self,
        alias: &str,
        collection: OwnedObjectPath,
    ) -> Result<OwnedObjectPath, zbus::fdo::Error> {
        let target = {
            let mut state = self.state.lock().await;
            if collection.as_str() == "/" {
                state.aliases.remove(alias);
                None
            } else if state.collections.contains_key(collection.as_str()) {
                state
                    .aliases
                    .insert(alias.to_string(), collection.as_str().to_string());
                Some(collection.as_str().to_string())
            } else {
                return Err(dbus_err("collection not found"));
            }
        };

        // The alias object has to follow the map, or clients keep reaching the
        // collection the alias used to point at.
        let _ = self
            .conn
            .object_server()
            .remove::<CollectionInterface, _>(Self::alias_path(alias).as_str())
            .await;

        if let Some(path) = target {
            self.publish_alias(alias, &path).await?;
        }

        Ok(owned_path("/"))
    }

    async fn unlock(
        &mut self,
        objects: Vec<OwnedObjectPath>,
    ) -> Result<(Vec<OwnedObjectPath>, OwnedObjectPath), zbus::fdo::Error> {
        // Clearing the per-collection flag cannot unlock anything while there is
        // no master password in memory. The spec's answer for "not now, ask the
        // user" is a prompt object: the client calls Prompt() on it and waits
        // for Completed, which is the flow libsecret already drives on its own.
        // Reporting the objects as unlocked instead made clients carry on and
        // hit LOCKED_MESSAGE.
        if master_password().is_none() {
            return Ok((Vec::new(), self.spawn_unlock_prompt(objects).await));
        }

        let mut out = Vec::new();
        // Igual que en `lock`: las colecciones que cambian de verdad, con sus
        // ítems, se anotan adentro y se avisan con el candado suelto.
        let mut abiertas: Vec<(String, Vec<String>)> = Vec::new();
        {
            let mut state = self.state.lock().await;
            for obj in &objects {
                let s = obj.as_str().to_string();
                if let Some(col) = state.collections.get_mut(&s) {
                    col.locked = false;
                    abiertas.push((s, col.items.clone()));
                    out.push(obj.clone());
                }
            }
        }

        // **Avisar el desbloqueo es lo mismo que avisar el bloqueo.** Si sólo se
        // avisara uno de los dos sentidos, el cliente que oyó «se bloqueó» se
        // quedaría creyendo que el llavero sigue bloqueado después del
        // `Unlock`, que es el otro camino para levantarlo.
        for (path, items) in &abiertas {
            announce_locked_changed(&self.conn, path, items).await;
        }

        Ok((out, owned_path("/")))
    }

    async fn lock(
        &mut self,
        objects: Vec<OwnedObjectPath>,
    ) -> Result<(Vec<OwnedObjectPath>, OwnedObjectPath), zbus::fdo::Error> {
        let mut out = Vec::new();
        // La colección que quedó bloqueada, con los ítems que tiene, para
        // avisar abajo. Se anotan **dentro** del recorrido porque es el único
        // lugar donde se sabe cuáles eran.
        let mut bloqueadas: Vec<(String, Vec<String>)> = Vec::new();
        {
            let mut state = self.state.lock().await;
            for obj in &objects {
                let s = obj.as_str().to_string();
                if let Some(col) = state.collections.get_mut(&s) {
                    col.locked = true;
                    bloqueadas.push((s, col.items.clone()));
                    out.push(obj.clone());
                }
            }
        }

        // El candado del estado ya está soltado, y por algo: emitir con el
        // tomado puede dejar al demonio entero sin contestar, y `Locked` acaba
        // de cambiar. Es el mismo cuidado que en el camino del desbloqueo, que
        // registra los objetos y avisa con el candado suelto.
        for (path, items) in &bloqueadas {
            announce_locked_changed(&self.conn, path, items).await;
        }

        Ok((out, owned_path("/")))
    }

    /// Los secretos de varios ítems, de una vez.
    ///
    /// **Acá no va `IsLocked`, y es a propósito.** Los ítems de una colección
    /// bloqueada se omiten y se devuelve el mapa parcial: es lo que contesta
    /// desde siempre, y pasarlo a error cambiaría el contrato con cada cliente
    /// que anda bien hoy —`libsecret` incluido, que ya sabe qué hacer con un
    /// `IsLocked— sin que el issue lo pida. Queda anotado acá para que la
    /// próxima vez que se toque no parezca un olvido: si algún día se decide
    /// pasarlo a error, es una decisión de contrato, no un nombre de error.
    ///
    /// La lectura de a uno sí lleva el nombre del estándar
    /// ([`ItemInterface::get_secret`]), y es la que usa el sincronizador de
    /// `vasak-accounts`.
    async fn get_secrets(
        &self,
        #[zbus(header)] cabecera: zbus::message::Header<'_>,
        items: Vec<OwnedObjectPath>,
        session: OwnedObjectPath,
        // Keyed by object path, not string: the spec declares `a{o(oayays)}`
        // and libsecret refuses the `a{s(oayays)}` a String key produces.
    ) -> Result<HashMap<OwnedObjectPath, SecretStruct>, zbus::fdo::Error> {
        // Una sola vez por llamada y por puerta, antes del lock, y sólo si la
        // lista tiene algún ítem protegido: el chequeo no depende del ítem
        // —depende de quién pregunta y de qué puerta—, y para una lista de
        // contraseñas comunes no hace falta.
        // Ver `get_secret`.
        let guards: Vec<SchemaGuard> = {
            let state = self.state.lock().await;
            items
                .iter()
                .filter_map(|ip| state.items.get(ip.as_str()).and_then(item_guard))
                .collect()
        };
        let autorizadas = authorized_guards(&self.conn, &cabecera, &self.state, &guards).await;

        let state = self.state.lock().await;
        let mut result = HashMap::new();
        for ip in &items {
            let ip_str = ip.as_str();
            // Skip items whose collection is locked.
            if state
                .collections
                .values()
                .any(|c| effectively_locked(c.locked) && c.items.iter().any(|p| p == ip_str))
            {
                continue;
            }
            if let Some(item) = state.items.get(ip.as_str()) {
                if let Some(ses) = state.sessions.get(session.as_str()) {
                    // Un ítem protegido se omite pero no corta el mapa entero:
                    // es el mismo trato que reciben las colecciones bloqueadas
                    // acá arriba, y el contrato de `GetSecrets` es devolver la
                    // parte que sí se puede leer.
                    if !access_allowed(item, &autorizadas) {
                        continue;
                    }
                    // Encrypted sessions used to be skipped outright here, so a
                    // client that opened one got an empty map back from
                    // GetSecrets and concluded it had no stored passwords.
                    let (parameters, value) = ses.encode(&item.secret)?;
                    result.insert(
                        ip.clone(),
                        SecretStruct {
                            session: session.clone(),
                            parameters,
                            value,
                            content_type: item.content_type.clone(),
                        },
                    );
                }
            }
        }
        Ok(result)
    }
}

// ── Unlock prompt ──────────────────────────────────────────

/// The dialog that asks for the password when the login did not provide it.
const PROMPTER: &str = "/usr/bin/vasak-keyring-prompt";

/// One `org.freedesktop.Secret.Prompt`, alive for a single unlock request.
///
/// The Secret Service spec puts asking the user behind this object: a client
/// that finds the keyring locked calls `Service.Unlock`, gets a prompt back,
/// calls `Prompt()` on it and waits for `Completed`. libsecret does all of that
/// on its own, so implementing it here is what makes every application — the
/// Vasak ones, browsers, editors — able to offer the unlock instead of failing.
///
/// The daemon does not draw anything: it runs the dialog, which unlocks through
/// the same private interface the PAM module uses, and then reports what
/// happened. Whether the password was right is not something this object needs
/// to know — only whether a master password ended up in memory.
pub struct PromptInterface {
    conn: Connection,
    path: String,
    /// What the caller asked to unlock, echoed back in `Completed`.
    objects: Vec<OwnedObjectPath>,
}

impl PromptInterface {
    /// Runs the dialog and answers the waiting client.
    async fn run(conn: Connection, path: String, objects: Vec<OwnedObjectPath>) {
        let unlocked = Self::ask().await && master_password().is_some();

        if let Ok(emitter) = SignalEmitter::new(&conn, path.as_str()) {
            let result = if unlocked { objects } else { Vec::new() };
            let value = Value::Array(zvariant::Array::from(result));
            let _ = Self::completed(&emitter, !unlocked, value).await;
        }

        // A prompt is good for one answer, and the client already has it.
        let _ = conn
            .object_server()
            .remove::<PromptInterface, _>(path.as_str())
            .await;
    }

    /// Shows the dialog and waits for it. `true` means the person went through
    /// with it; a cancel, a missing binary or a crash all mean `false`.
    ///
    /// It goes through `systemd-run --user` on purpose: the daemon starts with
    /// the session, usually before the compositor, so its own environment has no
    /// WAYLAND_DISPLAY and anything graphical it spawned directly would fail to
    /// open a window. The systemd user manager does have it, put there by
    /// `uwsm finalize` when the session came up.
    async fn ask() -> bool {
        let nonce = nuevo_nonce_de_prompt();
        let resultado = Self::lanzar(&nonce).await;
        // El nonce muere con el diálogo: de acá en más, un `execve` al binario
        // del diálogo ya no sirve para pasar la puerta de `Unlock`/`Reset`.
        olvidar_nonce_de_prompt(&nonce);
        resultado
    }

    /// Lanza el diálogo pasándole `nonce` por stdin y espera a que termine.
    async fn lanzar(nonce: &str) -> bool {
        let mut systemd = tokio::process::Command::new("systemd-run");
        systemd.args([
            "--user",
            "--wait",
            "--collect",
            "--quiet",
            "--pipe",
            PROMPTER,
        ]);
        match Self::correr_con_nonce(systemd, nonce).await {
            Some(exito) => exito,
            // `systemd-run` no está o no arrancó: se intenta el binario directo.
            None => Self::correr_con_nonce(tokio::process::Command::new(PROMPTER), nonce)
                .await
                .unwrap_or(false),
        }
    }

    /// Arranca `cmd`, le pasa `nonce` por stdin y espera. `None` si ni siquiera
    /// se pudo arrancar; `Some(exito)` con lo que contestó el diálogo si corrió.
    ///
    /// El nonce va por stdin —y nunca por argumento ni variable de entorno—
    /// porque mismo-uid lee el `cmdline` y el `environ` de otro proceso, pero no
    /// su stdin. El `--pipe` de `systemd-run` reenvía este stdin al diálogo.
    async fn correr_con_nonce(mut cmd: tokio::process::Command, nonce: &str) -> Option<bool> {
        use tokio::io::AsyncWriteExt;

        let mut hijo = cmd.stdin(std::process::Stdio::piped()).spawn().ok()?;
        if let Some(mut entrada) = hijo.stdin.take() {
            // Una línea y se cierra (el `entrada` se dropea al salir del bloque):
            // el diálogo lee el nonce y no espera más.
            let _ = entrada.write_all(format!("{nonce}\n").as_bytes()).await;
        }
        Some(hijo.wait().await.map(|s| s.success()).unwrap_or(false))
    }
}

#[interface(name = "org.freedesktop.Secret.Prompt")]
impl PromptInterface {
    /// Returns as soon as the dialog is on its way, per the spec: the answer
    /// travels in `Completed`. Blocking here instead would hold the client's
    /// method call open for as long as somebody takes to type.
    async fn prompt(&mut self, _window_id: String) -> Result<(), zbus::fdo::Error> {
        let conn = self.conn.clone();
        let path = self.path.clone();
        let objects = self.objects.clone();

        tokio::spawn(async move { Self::run(conn, path, objects).await });
        Ok(())
    }

    async fn dismiss(&mut self) -> Result<(), zbus::fdo::Error> {
        if let Ok(emitter) = SignalEmitter::new(&self.conn, self.path.as_str()) {
            let empty = Value::Array(zvariant::Array::from(Vec::<OwnedObjectPath>::new()));
            let _ = Self::completed(&emitter, true, empty).await;
        }

        let conn = self.conn.clone();
        let path = self.path.clone();
        tokio::spawn(async move {
            let _ = conn
                .object_server()
                .remove::<PromptInterface, _>(path.as_str())
                .await;
        });

        Ok(())
    }

    #[zbus(signal)]
    async fn completed(
        emitter: &SignalEmitter<'_>,
        dismissed: bool,
        result: Value<'_>,
    ) -> zbus::Result<()>;
}

// ── Rate limiting ──────────────────────────────────────────

/// Wrong passwords in a row before the daemon stops answering for a while.
const UNLOCK_MAX_ATTEMPTS: u32 = 3;
/// How long it stays shut after that.
const UNLOCK_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(30);

/// Failed attempts, and until when to refuse.
///
/// Anything running in the session can call `Unlock`, and without a limit it can
/// sit there trying passwords as fast as the daemon answers. That is not a new
/// exposure — whoever is in the session can also read the database file and
/// attack it offline — but at least it should not be the fastest way in, and a
/// program grinding away at it now has to wait like everyone else.
///
/// Only wrong answers count. Unlocking correctly clears the record, and so does
/// letting the cooldown expire.
struct UnlockAttempts {
    failures: u32,
    blocked_until: Option<std::time::Instant>,
}

fn unlock_attempts() -> &'static StdMutex<UnlockAttempts> {
    static ATTEMPTS: OnceLock<StdMutex<UnlockAttempts>> = OnceLock::new();
    ATTEMPTS.get_or_init(|| {
        StdMutex::new(UnlockAttempts {
            failures: 0,
            blocked_until: None,
        })
    })
}

/// Seconds left of the cooldown, or `None` when there is none.
fn unlock_blocked_for() -> Option<u64> {
    let mut attempts = unlock_attempts().lock().ok()?;
    let until = attempts.blocked_until?;
    let left = until.saturating_duration_since(std::time::Instant::now());

    if left.is_zero() {
        attempts.blocked_until = None;
        attempts.failures = 0;
        return None;
    }

    Some(left.as_secs().max(1))
}

fn note_failed_unlock() {
    if let Ok(mut attempts) = unlock_attempts().lock() {
        attempts.failures += 1;
        if attempts.failures >= UNLOCK_MAX_ATTEMPTS {
            attempts.failures = 0;
            attempts.blocked_until = Some(std::time::Instant::now() + UNLOCK_COOLDOWN);
        }
    }
}

fn note_successful_unlock() {
    if let Ok(mut attempts) = unlock_attempts().lock() {
        attempts.failures = 0;
        attempts.blocked_until = None;
    }
}

#[cfg(test)]
mod rate_limit_tests {
    use super::*;

    /// One test for the whole thing on purpose: the counter is process-wide, as
    /// it has to be, so two tests touching it in parallel would fight over it.
    #[test]
    fn three_wrong_passwords_close_the_door_and_the_right_one_opens_it() {
        // Las pruebas de `aplicar` también cuentan intentos fallidos —una
        // contraseña del inicio de sesión que no abre la base es uno—, así que
        // ésta va en fila con ellas.
        let _sesion = super::tests::estado_de_la_sesion().blocking_lock();
        assert_eq!(unlock_blocked_for(), None, "arranca sin bloqueo");

        for _ in 0..UNLOCK_MAX_ATTEMPTS - 1 {
            note_failed_unlock();
            assert_eq!(unlock_blocked_for(), None, "todavía quedan intentos");
        }

        note_failed_unlock();
        let left = unlock_blocked_for().expect("el tercer fallo bloquea");
        assert!(left <= UNLOCK_COOLDOWN.as_secs() && left > 0);

        // Unlocking is what clears it — including the wait, so somebody who
        // remembers the password is not left sitting out a cooldown.
        note_successful_unlock();
        assert_eq!(unlock_blocked_for(), None);

        // And the count starts over, rather than the next mistake locking again.
        note_failed_unlock();
        assert_eq!(unlock_blocked_for(), None);
        note_successful_unlock();
    }
}

// ── PAM unlock interface (called by pam_vasak_keyring.so) ──

pub struct PamUnlockInterface {
    state: Arc<Mutex<KeyringState>>,
    conn: Connection,
}

impl PamUnlockInterface {
    pub fn new(state: Arc<Mutex<KeyringState>>, conn: Connection) -> Self {
        Self { state, conn }
    }
}

impl PamUnlockInterface {
    /// Adopta `password` como contraseña maestra de la sesión, si abre la base.
    ///
    /// Vive acá y no dentro del método de D-Bus porque hay dos formas de llegar
    /// con la contraseña, y por buenas razones: el diálogo gráfico corre como el
    /// usuario y usa el bus, pero el módulo de PAM corre como root dentro del
    /// gestor de inicio de sesión y el bus de sesión no lo deja entrar. Ese
    /// llega por el socket de `unlock_socket.rs`.
    ///
    /// Si el inicio de sesión había entregado otra contraseña que no abría la
    /// base ([`rejected_login`]) y ésta sí la abre, la base se re-cifra con la del
    /// inicio de sesión: es la contraseña de la cuenta de ahora, y así el próximo
    /// inicio de sesión la abre solo (vasak-keyring#38).
    pub async fn aplicar(&self, password: &str) -> Result<bool, zbus::fdo::Error> {
        let _turno = unlock_turn().lock().await;
        self.aplicar_sin_turno(password).await
    }

    /// El cuerpo de [`Unlock`](Self::unlock) tras la puerta de identidad, aparte
    /// para poder probarlo sin un emisor. Sin una base en el disco no hay nada
    /// que desbloquear —el diálogo ni siquiera se lanza ([`spawn_unlock_prompt`]
    /// aborta sin base)—, así que una contraseña que llega por D-Bus sin base
    /// sólo puede ser un proceso de la sesión fijando la maestra antes del primer
    /// login (ver [`adopt_password`]). Se rechaza; la base se crea por el inicio
    /// de sesión ([`aplicar_desde_el_login`]) o por Reset, nunca por este camino.
    async fn aplicar_por_dbus(&self, password: &str) -> Result<bool, zbus::fdo::Error> {
        if !base_exists().await {
            return Err(zbus::fdo::Error::AccessDenied(
                "no hay un llavero que desbloquear".to_string(),
            ));
        }
        self.aplicar(password).await
    }

    /// [`Self::aplicar`] sin tomar el turno, para quien ya lo tiene.
    async fn aplicar_sin_turno(&self, password: &str) -> Result<bool, zbus::fdo::Error> {
        // Refused rather than answered `false`: the caller is being told to stop
        // trying, which is a different thing from the password being wrong, and
        // the dialog says so instead of blaming the password.
        if let Some(seconds) = unlock_blocked_for() {
            return Err(dbus_err(format!(
                "demasiados intentos fallidos: probá de nuevo en {seconds} s"
            )));
        }

        let path = match keyring_path() {
            Some(p) => p,
            None => return Ok(false),
        };

        // Toda la decisión sobre la contraseña vive en `adopt_password`: acá sólo
        // se recarga la colección con lo que salió de ahí.
        let Some(db) = adopt_password(&path, password).await.map_err(dbus_err)? else {
            return Ok(false);
        };

        // Si el inicio de sesión entregó una maestra que no abrió la base
        // (`rejected_login`) y ésta sí abre, la base se re-cifra con la del login.
        // El turno de guardado se toma **antes** de publicar y se sostiene hasta
        // el re-cifrado: entre publicar —que habilita las escrituras— y el
        // reencrypt, la maestra en memoria es la que acaba de abrir (la de la sal
        // vieja, en un cambio de machine-id), y un guardado externo que se colara
        // ahí escribiría la base con ella y sellaría la marca con el machine-id de
        // ahora. Si el demonio muriera en esa ventana, en disco quedaría una base
        // de la sal vieja con una marca que dice la de ahora, y el diálogo ya no
        // podría ofrecer la recuperación (vasak-keyring#38). Con el turno tomado
        // desde antes, ningún guardado se cuela: todos lo toman antes de
        // fotografiar y escribir.
        let login_rechazado = rejected_login();
        let hay_que_recifrar = login_rechazado
            .as_ref()
            .map(|login| login.as_str() != password)
            .unwrap_or(false);
        let _turno = if hay_que_recifrar {
            Some(save_turn().lock().await)
        } else {
            None
        };

        self.publicar(db).await?;

        // Backfill para bases escritas antes de este cambio: si la base abrió y
        // no hay marca, la maestra que la abrió es la del `machine-id` de ahora
        // —si fuera la de otro no habría abierto, porque la recuperación por
        // cambio de `machine-id` sólo corre cuando la marca ya existe—. Dejarla
        // registrada hace que un cambio posterior se pueda recuperar sin esperar
        // al primer guardado (vasak-keyring#38). Sólo con base en disco: una
        // marca sin base re-derivaría contra una base que todavía no existe.
        if path.exists() && read_machine_sidecar(&path).is_none() {
            write_machine_sidecar(&path);
        }

        if let Some(login) = login_rechazado {
            forget_rejected_login();
            if hay_que_recifrar {
                let items: Vec<ItemInfo> = {
                    let state = self.state.lock().await;
                    state.items.values().cloned().collect()
                };
                match reencrypt(&path, &items, &login, password) {
                    Ok(()) => println!(
                        "vasak-keyring: el llavero quedó cifrado con la contraseña de la cuenta \
                         de ahora"
                    ),
                    Err(e) => eprintln!(
                        "vasak-keyring: el llavero abrió, pero no se pudo cifrar con la \
                         contraseña de ahora ({e}); sigue con la anterior"
                    ),
                }
            }
        }

        Ok(true)
    }

    /// Lo mismo, con una contraseña que llegó por el socket de desbloqueo.
    ///
    /// Si la mandó **root** —el módulo de PAM, que acaba de validarla contra la
    /// cuenta— un rechazo no es un error de tipeo: es una base cifrada con otra.
    /// Sólo entonces se anota, para que el diálogo y los mensajes lo digan y para
    /// poder re-cifrar o empezar de nuevo con ella.
    ///
    /// Una entrega que no sea de root (`desde_root == false`) no se anota nunca.
    /// Hoy el socket ya no deja entrar a nadie más (`par_autorizado`), pero esta
    /// regla no depende de eso: si un proceso de la sesión llegara hasta acá y su
    /// rechazo contara, elegiría con qué maestra queda cifrada la base al próximo
    /// desbloqueo. Tampoco con el llavero ya abierto: ahí no hay nada que migrar,
    /// y la marca quedaría esperando al próximo inicio de sesión.
    pub async fn aplicar_desde_el_login(
        &self,
        password: &str,
        desde_root: bool,
    ) -> Result<bool, zbus::fdo::Error> {
        let _turno = unlock_turn().lock().await;
        let ya_abierto = master_adopted();
        let abierto = self.aplicar_sin_turno(password).await;
        if should_remember_rejection(&abierto, desde_root, ya_abierto, base_exists().await) {
            remember_rejected_login(password);
        }
        abierto
    }

    /// Aparta la base que la contraseña del inicio de sesión no abre y empieza una
    /// vacía con ésa.
    ///
    /// Es la salida cuando la contraseña vieja no aparece. **No borra nada**: el
    /// archivo queda al lado, renombrado, por si la contraseña aparece después.
    ///
    /// Sólo se puede con el llavero bloqueado y una contraseña del inicio de sesión
    /// rechazada, y nunca con otra: la base nueva queda cifrada con la que va a
    /// llegar en cada inicio de sesión, que es justamente lo que se quiere, y un
    /// proceso de la sesión no puede usarlo para elegir con qué se cifra.
    async fn apartar_y_empezar(&self) -> Result<String, zbus::fdo::Error> {
        let _turno = unlock_turn().lock().await;
        if master_adopted() {
            return Err(dbus_err(
                "el llavero está abierto: no hay nada que apartar".to_string(),
            ));
        }
        let Some(login) = rejected_login() else {
            return Err(dbus_err(
                "sólo se puede apartar el llavero cuando la contraseña del inicio de sesión no \
                 lo abre"
                    .to_string(),
            ));
        };
        let path = keyring_path()
            .ok_or_else(|| dbus_err("no se pudo determinar la ruta del llavero".to_string()))?;

        let aside = set_aside(&path, now()).map_err(dbus_err)?;
        eprintln!(
            "vasak-keyring: se apartó el llavero que no abría en {}",
            aside.display()
        );

        forget_rejected_login();
        let Some(db) = adopt_password(&path, &login).await.map_err(dbus_err)? else {
            return Err(dbus_err(
                "se apartó el llavero, pero no se pudo empezar uno nuevo".to_string(),
            ));
        };
        self.publicar(db).await?;

        // `set_aside` quitó la marca: la colección que sigue es otra, y su
        // `Created` tiene que serlo ya, no recién en el próximo arranque.
        // Normalmente un desbloqueo conserva el `Created` que ya tiene.
        let created = default_collection_created();
        if let Some(col) = self
            .state
            .lock()
            .await
            .collections
            .get_mut("/org/freedesktop/secrets/collection/login")
        {
            col.created = created;
        }

        Ok(aside.display().to_string())
    }

    /// Carga en la colección del login la base que acaba de abrirse y la publica.
    async fn publicar(&self, db: crypto::KeyringDatabase) -> Result<(), zbus::fdo::Error> {
        let coll_path = "/org/freedesktop/secrets/collection/login".to_string();

        // La carga y el levantamiento del bloqueo van en una sola función, y en ese
        // orden: mientras la lista de entradas en memoria no sea la del disco no se
        // puede escribir. Sacarlos en funciones separadas fue lo que abrió la
        // ventana; ver `reload_collection`.
        let (item_paths, stale_paths) = reload_collection(&self.state, &coll_path, &db).await;
        // Lo que se publica y se avisa es lo que el bus puede ver: los secretos
        // del portal quedan en memoria para el backend y fuera del bus (#33).
        let item_paths = published_paths(&*self.state.lock().await, &item_paths);

        for ip in &stale_paths {
            let _ = self
                .conn
                .object_server()
                .remove::<ItemInterface, _>(ip.as_str())
                .await;
        }

        for ip in &item_paths {
            let iface = ItemInterface {
                state: self.state.clone(),
                conn: self.conn.clone(),
                path: ip.clone(),
            };
            self.conn
                .object_server()
                .at(ip.clone(), iface)
                .await
                .map(|_| ())
                .map_err(|e| dbus_err(format!("{e}")))?;
        }

        let iface = CollectionInterface {
            state: self.state.clone(),
            conn: self.conn.clone(),
            path: coll_path.clone(),
            alias: "login".into(),
        };
        self.conn
            .object_server()
            .at(coll_path.clone(), iface)
            .await
            .map(|_| ())
            .map_err(|e| dbus_err(format!("{e}")))?;

        // Everything above changed the answer of the `Locked` properties from
        // true to false. Applications started before the unlock cached the old
        // value, so without a change notification they keep believing the
        // keyring is unusable for the rest of the session.
        announce_locked_changed(&self.conn, &coll_path, &item_paths).await;

        Ok(())
    }
}

/// Un turno para todo lo que cambia con qué maestra se abre la base: los dos
/// desbloqueos y `Reset`. Sin él, un `Unlock` con la contraseña vieja que leyó
/// la base antes de que `Reset` la apartara podía terminar después y dejar en
/// memoria la colección nueva con la maestra vieja.
fn unlock_turn() -> &'static Mutex<()> {
    static TURN: OnceLock<Mutex<()>> = OnceLock::new();
    TURN.get_or_init(|| Mutex::new(()))
}

/// Si esta sesión ya adoptó una maestra (no cuenta la variable de entorno de
/// las pruebas: lo que importa es si una contraseña abrió la base).
fn master_adopted() -> bool {
    master_store().lock().map(|g| g.is_some()).unwrap_or(false)
}

/// Si un rechazo que llegó por el socket se anota como «la contraseña del
/// inicio de sesión no abre la base». Ver [`PamUnlockInterface::aplicar_desde_el_login`].
fn should_remember_rejection(
    abierto: &Result<bool, zbus::fdo::Error>,
    desde_root: bool,
    ya_abierto: bool,
    hay_base: bool,
) -> bool {
    matches!(abierto, Ok(false)) && desde_root && !ya_abierto && hay_base
}

/// Si quien pide `Reset` es el diálogo del llavero, por el ejecutable detrás de
/// su pid. Es el mismo criterio que la puerta del almacén: no es infalible
/// —el pid se puede reciclar—, pero deja afuera a cualquier otro programa de la
/// sesión, que si no podría apartar la base que AppArmor no lo deja tocar.
fn is_the_prompter(ejecutable: &str) -> bool {
    ejecutable == PROMPTER
}

/// Los nonces de lanzamiento del diálogo que ahora mismo son válidos.
///
/// `is_the_prompter` lee `/proc/<pid>/exe` del emisor **después** de recibir el
/// mensaje, así que es TOCTOU: un proceso de la sesión manda `Unlock`/`Reset`,
/// limpia `FD_CLOEXEC` del socket del bus y hace `execve` al binario del
/// diálogo manteniendo pid y conexión; si la lectura del `exe` cae tras el
/// `execve`, pasa la puerta. Este nonce cierra el residual: el demonio genera un
/// secreto fresco por cada lanzamiento del diálogo y se lo pasa **por stdin**
/// (ver [`PromptInterface::ask`]); `Unlock`/`Reset` lo exigen además de la
/// puerta de identidad. Un proceso que hace `execve` al binario del diálogo
/// hereda su pid pero no el nonce, que nunca tocó un argumento ni el entorno
/// —donde mismo-uid lee `/proc/<pid>/cmdline` y `/proc/<pid>/environ`—.
///
/// Es un conjunto y no un `Option` porque puede haber más de un diálogo vivo a
/// la vez (dos clientes del Secret Service que piden desbloqueo). Cada
/// lanzamiento mete el suyo antes de arrancar el proceso y lo saca cuando el
/// proceso termina ([`PromptInterface::ask`]): el nonce vale **mientras el
/// diálogo vive**, así puede reintentar la contraseña varias veces sin que el
/// demonio lo relance.
fn prompt_nonces() -> &'static StdMutex<HashSet<String>> {
    static NONCES: OnceLock<StdMutex<HashSet<String>>> = OnceLock::new();
    NONCES.get_or_init(|| StdMutex::new(HashSet::new()))
}

/// Genera un nonce de lanzamiento fresco y lo registra como válido.
fn nuevo_nonce_de_prompt() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let nonce = hex::encode(bytes);
    if let Ok(mut set) = prompt_nonces().lock() {
        set.insert(nonce.clone());
    }
    nonce
}

/// Deja de aceptar `nonce`: el diálogo que lo tenía ya terminó.
fn olvidar_nonce_de_prompt(nonce: &str) {
    if let Ok(mut set) = prompt_nonces().lock() {
        set.remove(nonce);
    }
}

/// Si `nonce` lo registró un lanzamiento del diálogo que todavía no terminó. Un
/// nonce vacío —el emisor no mandó ninguno— nunca está en el conjunto.
fn nonce_de_prompt_valido(nonce: &str) -> bool {
    prompt_nonces()
        .lock()
        .map(|set| set.contains(nonce))
        .unwrap_or(false)
}

/// Si una llamada a `Unlock`/`Reset` pasa las **dos** puertas: el emisor es el
/// diálogo del llavero ([`is_the_prompter`]) y trae un nonce de lanzamiento vivo
/// ([`nonce_de_prompt_valido`]). La segunda es la que cierra el TOCTOU de la
/// primera; se exigen las dos.
fn prompt_autorizado(ejecutable: &str, nonce: &str) -> bool {
    is_the_prompter(ejecutable) && nonce_de_prompt_valido(nonce)
}

/// Si hay una base en el disco. Un error al mirar cuenta como que sí: lo que se
/// decide con esto es si hay algo que no abrió.
async fn base_exists() -> bool {
    match keyring_path() {
        Some(path) => !matches!(tokio::fs::try_exists(&path).await, Ok(false)),
        None => false,
    }
}

/// Vuelve a escribir la base con la maestra `nueva`, desde la `anterior` que la
/// abrió.
///
/// Si la escritura falla, la maestra en memoria vuelve a ser la anterior: la base
/// del disco sigue cifrada con ésa, y quedarse con la nueva haría que el próximo
/// guardado de la sesión la cifrara con otra contraseña a medias.
fn reencrypt(
    path: &std::path::Path,
    items: &[ItemInfo],
    nueva: &str,
    anterior: &str,
) -> Result<(), String> {
    set_master_password(nueva);
    write_to(path, items).inspect_err(|_| set_master_password(anterior))
}

/// Resultado de re-cifrar la base al cambiar la contraseña de la cuenta.
///
/// Cada variante es una respuesta distinta para el socket de rekey y una línea
/// distinta en el diario. `NoAbre` no es un error: es la regla no destructiva en
/// acción —la base está cifrada con otra contraseña y no se toca—, y de eso se
/// encarga el flujo de recuperación del próximo inicio de sesión.
pub enum RekeyResultado {
    /// Se re-cifró con la maestra nueva, o no había base todavía: nada que perder.
    Hecho,
    /// La base existe pero la maestra vieja no la abre. No se re-cifra nada.
    NoAbre,
    /// No se pudo leer o escribir la base.
    Error(String),
}

/// Re-cifra la base del disco con `nueva`, descifrándola con `vieja`.
///
/// Es el camino proactivo de vasak-keyring#38: el módulo de PAM lo dispara con
/// `pam_sm_chauthtok` al cambiar la contraseña de la cuenta, antes de que el
/// próximo inicio de sesión se tope con una base que su contraseña ya no abre.
/// Resuelve la ruta como `aplicar`, desde el entorno del demonio.
pub async fn rekey_contrasena(vieja: &str, nueva: &str) -> RekeyResultado {
    let Some(path) = keyring_path() else {
        return RekeyResultado::Error("no se pudo determinar la ruta del llavero".to_string());
    };
    rekey_en(&path, vieja, nueva).await
}

/// [`rekey_contrasena`] con la ruta explícita, para poder probarla sin el entorno.
///
/// **No destructivo**: si la base no abre con `vieja`, no se escribe nada. Puede
/// pasar si se cifró con una contraseña aún más vieja que nunca se recuperó; en
/// ese caso queda para el flujo de recuperación del diálogo, que ya existe.
async fn rekey_en(path: &std::path::Path, vieja: &str, nueva: &str) -> RekeyResultado {
    // El mismo orden de candados que el resto de lo que cambia con qué maestra se
    // abre la base —primero el turno de desbloqueo, después el de guardado— para
    // que un guardado en curso no escriba su foto encima del re-cifrado y un
    // desbloqueo no corra a la vez.
    let _desbloqueo = unlock_turn().lock().await;
    let _guardado = save_turn().lock().await;

    let raw = match leer_base(path).await {
        Ok(Some(raw)) => raw,
        // Máquina nueva, sin base todavía: nada que re-cifrar. La contraseña de la
        // cuenta nueva será la maestra de la base que se cree al primer guardado.
        Ok(None) => return RekeyResultado::Hecho,
        Err(e) => return RekeyResultado::Error(e.to_string()),
    };

    let db = match crypto::decrypt_database(&raw, vieja) {
        Ok(db) => db,
        // Regla no destructiva: la base está cifrada con otra. No se toca.
        Err(_) => return RekeyResultado::NoAbre,
    };

    let data = match crypto::encrypt_database(&db, nueva) {
        Ok(d) => d,
        Err(e) => return RekeyResultado::Error(e),
    };
    if let Err(e) = write_atomically(path, &data) {
        return RekeyResultado::Error(format!("no se pudo escribir {}: {e}", path.display()));
    }

    // Si esta sesión tenía la vieja en memoria, seguirla a la nueva: el disco ya
    // quedó con la nueva, y un guardado posterior con la vieja volvería a cifrar la
    // base con una contraseña que el próximo inicio de sesión no forma. Con el
    // llavero cerrado no se toca la memoria: el próximo login con la nueva lo abre.
    //
    // Se mira y se escribe el `master_store` **directo y bajo un solo candado**, y
    // no `master_password()`/`set_master_password()`: el primero cae a la variable
    // de entorno `VASAK_KEYRING_PASSWORD`, así que con el llavero cerrado pero esa
    // variable igual a la vieja, el rekey abriría la sesión sin login —justo lo que
    // el comentario de arriba dice que no pasa—. Y tomar el candado dos veces abre
    // una ventana entre el chequeo y la escritura.
    if let Ok(mut guard) = master_store().lock() {
        if guard.as_ref().is_some_and(|m| m.as_str() == vieja) {
            *guard = Some(Zeroizing::new(nueva.to_string()));
        }
    }

    RekeyResultado::Hecho
}

/// Renombra la base a `keyring.db.apartada-<segundos>` y devuelve la ruta nueva.
///
/// Con `rename` y no copiando: es el mismo directorio, así que es atómico y no
/// hay un momento con dos bases ni con ninguna a medio escribir.
fn set_aside(path: &std::path::Path, seconds: u64) -> Result<std::path::PathBuf, String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "keyring.db".to_string());
    let aside = path.with_file_name(format!("{name}.apartada-{seconds}"));
    if aside.exists() {
        return Err(format!("ya existe {}", aside.display()));
    }
    // La base que viene es otra colección: sin los ítems de la apartada, quien
    // atara su clave a la identidad vieja tiene que enterarse de que cambió.
    //
    // La marca se quita **antes** de mover la base y su fallo corta: si se
    // quitara después y fallara, la base nueva heredaría la identidad de la
    // apartada y el `Reset` habría contestado que salió bien. Quitada antes, un
    // fallo deja todo donde estaba. Si es el movimiento el que falla, se
    // devuelve la marca, para que la base que sigue ahí conserve su identidad.
    let sidecar = created_sidecar_path(path);
    let guardada = std::fs::read(&sidecar).ok();
    match std::fs::remove_file(&sidecar) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("no se pudo quitar {}: {e}", sidecar.display())),
    }
    if let Err(e) = std::fs::rename(path, &aside) {
        if let Some(guardada) = guardada {
            let _ = write_atomically(&sidecar, &guardada);
        }
        return Err(format!("no se pudo apartar {}: {e}", path.display()));
    }
    Ok(aside)
}

#[interface(name = "org.vasak.Keyring")]
impl PamUnlockInterface {
    /// El desbloqueo por D-Bus, que usa el diálogo gráfico.
    ///
    /// Sólo lo acepta el diálogo del llavero ([`is_the_prompter`]), igual que
    /// [`Reset`](Self::reset): con una base todavía sin crear, la contraseña que
    /// llega es la maestra de la base que se va a crear (ver [`adopt_password`]),
    /// así que cualquier proceso de la sesión —un AppImage confinado incluido, al
    /// que AppArmor le niega la base pero no el bus— podría fijarla antes que el
    /// diálogo y dejar el llavero cifrado con una contraseña que conoce. Es la
    /// misma amenaza que `par_autorizado` cierra en el socket de desbloqueo, que
    /// por eso rechaza al propio usuario; este es el otro camino, y va con la
    /// misma puerta.
    ///
    /// Esa puerta es doble ([`prompt_autorizado`]): el ejecutable detrás del pid
    /// y el nonce que el demonio le pasó al diálogo por stdin al lanzarlo. El
    /// nonce cierra el TOCTOU de [`is_the_prompter`] —un `execve` al binario del
    /// diálogo hereda su pid pero no el nonce—.
    async fn unlock(
        &mut self,
        password: &str,
        nonce: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] cabecera: zbus::message::Header<'_>,
    ) -> Result<bool, zbus::fdo::Error> {
        match ejecutable_del_emisor(conn, &cabecera).await {
            Ok(ejecutable) if prompt_autorizado(&ejecutable, nonce) => {}
            Ok(ejecutable) => {
                eprintln!(
                    "vasak-keyring: se rechaza Unlock de {ejecutable}: sólo lo puede pedir el \
                     diálogo del llavero con el nonce de su lanzamiento"
                );
                return Err(zbus::fdo::Error::AccessDenied(
                    "sólo el diálogo del llavero puede desbloquearlo".to_string(),
                ));
            }
            Err(motivo) => {
                eprintln!("vasak-keyring: se rechaza Unlock: {motivo}");
                return Err(zbus::fdo::Error::AccessDenied(
                    "no se pudo identificar a quien pidió desbloquear el llavero".to_string(),
                ));
            }
        }
        self.aplicar_por_dbus(password).await
    }

    /// Aparta la base que no abre y empieza una vacía con la contraseña del
    /// inicio de sesión. Devuelve dónde quedó la apartada. Ver
    /// [`PamUnlockInterface::apartar_y_empezar`].
    ///
    /// Sólo lo acepta el diálogo del llavero ([`prompt_autorizado`]: su ejecutable
    /// y el nonce de lanzamiento que el demonio le pasó por stdin): es quien le
    /// pidió confirmación a la persona, y el nonce cierra el TOCTOU de identidad.
    async fn reset(
        &mut self,
        nonce: &str,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] cabecera: zbus::message::Header<'_>,
    ) -> Result<String, zbus::fdo::Error> {
        match ejecutable_del_emisor(conn, &cabecera).await {
            Ok(ejecutable) if prompt_autorizado(&ejecutable, nonce) => {}
            Ok(ejecutable) => {
                eprintln!(
                    "vasak-keyring: se rechaza Reset de {ejecutable}: sólo lo puede pedir el \
                     diálogo del llavero con el nonce de su lanzamiento"
                );
                return Err(zbus::fdo::Error::AccessDenied(
                    "sólo el diálogo del llavero puede apartarlo".to_string(),
                ));
            }
            Err(motivo) => {
                eprintln!("vasak-keyring: se rechaza Reset: {motivo}");
                return Err(zbus::fdo::Error::AccessDenied(
                    "no se pudo identificar a quien pidió apartar el llavero".to_string(),
                ));
            }
        }
        self.apartar_y_empezar().await
    }

    /// Si la contraseña con la que se inició sesión no abre la base: el diálogo
    /// lo lee para pedir la contraseña **anterior** en vez de la de la cuenta.
    #[zbus(property)]
    async fn login_password_rejected(&self) -> bool {
        rejected_login().is_some()
    }

    /// El `machine-id` con el que se cifró la base, si difiere del de ahora;
    /// vacío si no. El diálogo lo lee para re-derivar la maestra con la sal de
    /// antes y recuperar una base que un cambio de `/etc/machine-id` dejó sin
    /// abrir (vasak-keyring#38). No es secreto: `/etc/machine-id` lo lee
    /// cualquier proceso de la sesión.
    #[zbus(property)]
    async fn mismatched_machine_id(&self) -> String {
        mismatched_machine_id()
    }
}

// ── Secreto maestro por aplicación (portal Secret) ─────────

/// Cuántos bytes tiene el secreto maestro que se le da a una aplicación.
///
/// Es una clave, no una contraseña: no la escribe nadie, así que conviene que
/// sea larga. 64 bytes es lo que usan las otras implementaciones del portal.
const PORTAL_SECRET_LEN: usize = 64;

/// Serializa la creación de secretos maestros.
///
/// Sin esto, dos pedidos simultáneos para la misma aplicación pasan los dos por
/// el «¿ya existe?», los dos generan, y los dos insertan **con rutas distintas**
/// —el contador de items da ids distintos— así que quedan dos entradas con los
/// mismos atributos. Después, `find` recorre un `HashMap`: devuelve una o la otra
/// según el orden interno, que no es estable. Lo que la aplicación cifró con la
/// que recibió primero deja de abrirse.
///
/// Un único candado global y no uno por aplicación: un secreto maestro se crea
/// una vez en la vida de cada programa, así que serializarlos todos no cuesta
/// nada y no hay que mantener un mapa de candados.
fn creation_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Los atributos con los que el demonio guarda el secreto de `app_id`: el
/// esquema del portal, la aplicación, y la marca de que lo creó el demonio.
fn portal_attributes(app_id: &str) -> HashMap<String, String> {
    HashMap::from([
        (ATRIBUTO_ESQUEMA.to_string(), PORTAL_SCHEMA.to_string()),
        ("app_id".to_string(), app_id.to_string()),
        (
            PORTAL_ORIGIN_ATTRIBUTE.to_string(),
            PORTAL_ORIGIN_VALUE.to_string(),
        ),
    ])
}

/// Los atributos con los que se guardaba el secreto de `app_id` hasta 0.7.8,
/// sin la marca. Un ítem así no se le da a la aplicación: ver
/// [`app_master_secret`].
fn legacy_portal_attributes(app_id: &str) -> HashMap<String, String> {
    HashMap::from([
        (ATRIBUTO_ESQUEMA.to_string(), PORTAL_SCHEMA.to_string()),
        ("app_id".to_string(), app_id.to_string()),
    ])
}

/// El secreto maestro de una aplicación, creándolo la primera vez.
///
/// La especificación del portal pide que sea **único por aplicación y estable
/// mientras esté instalada**, así que no se deriva de nada: se genera al azar la
/// primera vez y queda guardado en el llavero. Si se derivara de la contraseña
/// maestra, cambiar la contraseña de la cuenta cambiaría el secreto de todas las
/// aplicaciones a la vez, y lo que cada una hubiera cifrado con él dejaría de
/// abrirse.
///
/// **No se publica en el Secret Service.** Hasta 0.7.8 quedaba como una
/// entrada más, y eso era el agujero: cualquier proceso de la sesión podía
/// leerlo, cambiarlo, borrarlo o plantarlo antes (#33). Ahora es del demonio;
/// ver «El espacio de nombres del portal».
///
/// **Y un secreto de antes de esta versión no se entrega.** Mientras el esquema
/// estuvo abierto, cualquiera pudo haber creado el de una aplicación que todavía
/// no lo había pedido, y uno plantado no se distingue de uno legítimo: los dos
/// tienen los mismos atributos y un secreto que cualquiera sabe generar. Por
/// eso sólo se busca el que lleva [`PORTAL_ORIGIN_ATTRIBUTE`], que desde esta
/// versión sólo puede ponerlo el demonio —y que en una base de antes se quita
/// al cargar, porque entonces la podía poner cualquiera—, y el de antes queda
/// en la base sin usarse ni borrarse. La aplicación recibe uno nuevo y deja de abrir lo que
/// había cifrado con el anterior: es el precio de no darle una clave que otro
/// puede conocer. En VasakOS el precio es chico —el portal Secret lo usan las
/// aplicaciones en sandbox, y el sistema no las trae— y queda en el diario.
pub async fn app_master_secret(
    state: &Arc<Mutex<KeyringState>>,
    app_id: &str,
) -> Result<Vec<u8>, String> {
    if app_id.is_empty() {
        // Sin identidad no hay a qué atarlo. Devolver algo acá sería darle el
        // mismo secreto a todo lo que pregunte.
        return Err("la aplicación no tiene identificador".into());
    }
    // `ensure_unlocked` y no un «¿hay contraseña maestra?» propio: esta función
    // crea una entrada y la guarda, así que es una escritura más —y va por el
    // backend del portal, no por un alta de una aplicación—, y con la base sin
    // descifrar escribiría una base vacía por encima de la que la persona tenía.
    ensure_unlocked()?;

    let attributes = portal_attributes(app_id);

    // Todo el «buscar, y si no está crear» va bajo un mismo candado: si dos
    // pedidos simultáneos pasaran los dos por la búsqueda, crearían dos secretos
    // distintos para la misma aplicación. Ver `creation_lock`.
    let _guard = creation_lock().lock().await;

    if let Some(existing) = find_secret(state, &attributes).await {
        return Ok(existing);
    }

    if find_secret(state, &legacy_portal_attributes(app_id))
        .await
        .is_some()
    {
        eprintln!(
            "vasak-keyring: «{app_id}» tenía un secreto del portal de antes de 0.7.9, cuando \
             cualquier proceso podía crearlo o cambiarlo. No se le entrega: recibe uno nuevo, \
             y lo que haya cifrado con el anterior deja de abrirse (Vasak-OS/vasak-keyring#33)"
        );
    }

    use rand::RngCore;
    let mut secret = vec![0u8; PORTAL_SECRET_LEN];
    rand::thread_rng().fill_bytes(&mut secret);

    let collection = "/org/freedesktop/secrets/collection/login";
    let path = {
        let mut state = state.lock().await;
        let path = format!("{collection}/items/{}", state.take_item_id());

        state.items.insert(
            path.clone(),
            ItemInfo {
                label: format!("Secreto de {app_id}"),
                attributes,
                secret: secret.clone(),
                content_type: "application/octet-stream".into(),
                created: now(),
                modified: now(),
            },
        );
        if let Some(col) = state.collections.get_mut(collection) {
            col.items.push(path.clone());
            col.modified = now();
        }
        path
    };

    // Se guarda **antes** de devolverlo. Si el disco falla, la aplicación no debe
    // recibir un secreto que en el próximo arranque no va a existir: cifraría sus
    // datos con una clave que se pierde.
    let turno = save_turn().lock().await;
    let items: Vec<ItemInfo> = {
        let state = state.lock().await;
        state.items.values().cloned().collect()
    };
    let guardado = save_db(&items);
    drop(turno);
    if let Err(e) = guardado {
        // Y si falló, el secreto se deshace. Dejándolo en memoria, el próximo
        // pedido lo encontraría y lo devolvería sin volver a intentar escribir:
        // un error transitorio de disco alcanzaría para que la aplicación cifre
        // con una clave que desaparece al reiniciar.
        let mut state = state.lock().await;
        state.items.remove(&path);
        if let Some(col) = state.collections.get_mut(collection) {
            col.items.retain(|p| p != &path);
        }
        return Err(e);
    }

    Ok(secret)
}

/// Busca un secreto ya guardado por sus atributos, exactos.
async fn find_secret(
    state: &Arc<Mutex<KeyringState>>,
    attributes: &HashMap<String, String>,
) -> Option<Vec<u8>> {
    let state = state.lock().await;
    state
        .items
        .values()
        .find(|item| &item.attributes == attributes)
        .map(|item| item.secret.clone())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_bus::{self, pid_inexistente, BusFalso};
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    /// Un directorio propio para cada prueba, que se borra al terminar.
    ///
    /// No hay `tempfile` entre las dependencias y no compensa agregar una por
    /// un directorio: el pid más un contador alcanzan, porque las pruebas de un
    /// mismo binario corren como hilos de un mismo proceso.
    struct DirDePrueba(PathBuf);

    impl DirDePrueba {
        fn nuevo(nombre: &str) -> Self {
            static SIGUIENTE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = SIGUIENTE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("vasak-keyring-{nombre}-{}-{n}", std::process::id()));
            // Por si una corrida anterior murió sin llegar al `Drop`.
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("no se pudo crear el directorio de la prueba");
            DirDePrueba(dir)
        }

        fn ruta(&self) -> &std::path::Path {
            &self.0
        }
    }

    // El borrado va en `Drop` y no al final de cada prueba para que también
    // corra cuando la prueba falla: el pánico desenrolla, y el `Drop` también.
    impl Drop for DirDePrueba {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn una_base_inexistente_no_es_un_error() {
        // El caso normal de una máquina recién instalada: no hay archivo y eso
        // no es un fallo. Si esto volviera a ser un error, nadie podría
        // desbloquear un llavero nuevo.
        let dir = DirDePrueba::nuevo("sin-base");

        let leido = leer_base(&dir.ruta().join("keyring.db"))
            .await
            .expect("una base que todavía no existe no puede fallar");

        assert!(leido.is_none(), "todavía no hay nada que leer");
    }

    #[tokio::test]
    async fn la_base_se_lee_entera() {
        // Los bytes que salen tienen que ser los que están en el archivo, sin
        // truncar ni alterar: de ahí sale el texto cifrado que después se
        // descifra, y un cambio acá se manifiesta como «la contraseña no abre
        // la base» con una base perfectamente buena.
        let dir = DirDePrueba::nuevo("base");
        let ruta = dir.ruta().join("keyring.db");
        let crudo: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        tokio::fs::write(&ruta, &crudo).await.unwrap();

        let leido = leer_base(&ruta)
            .await
            .expect("una base legible no puede fallar")
            .expect("la base existe");

        assert_eq!(leido, crudo);
    }

    #[tokio::test]
    async fn una_base_ilegible_no_se_toma_por_una_base_vacia() {
        // Un archivo que existe y del que no se puede leer no es una base
        // nueva. Si volviera a tratarse como una vacía, el primer guardado
        // escribiría encima de la base que la persona tenía.
        let dir = DirDePrueba::nuevo("base-ilegible");
        let archivo = dir.ruta().join("keyring.db");
        tokio::fs::write(&archivo, b"no se puede leer esto")
            .await
            .unwrap();
        // Un componente del camino que es un archivo: la lectura falla con
        // ENOTDIR, que no es «no existe». Sirve para probar el caso sea cual
        // sea el uid con el que corran las pruebas —un archivo en 0000 lo leen
        // sin problema como root, y estas pruebas se corren en CI como root.
        let debajo_de_un_archivo = archivo.join("keyring.db");

        let error = leer_base(&debajo_de_un_archivo)
            .await
            .expect_err("leer debajo de un archivo tiene que fallar");

        assert_ne!(
            error.kind(),
            std::io::ErrorKind::NotFound,
            "esto no es una base inexistente: es un error de lectura"
        );
    }

    #[tokio::test]
    async fn una_coleccion_nueva_arranca_vacia_sin_que_falte_la_base() {
        // El primer caso de los tres, del lado del que decide: una máquina sin
        // base tiene que poder registrar su colección. Si esto volviera a ser un
        // error, no se podría ni crear el primer llavero de una instalación
        // nueva.
        let dir = DirDePrueba::nuevo("coleccion-sin-base");

        let carga = items_from_disk(&dir.ruta().join("keyring.db"), None)
            .await
            .expect("una base que todavía no existe no puede impedir la colección");

        assert!(carga.items.is_empty(), "no hay nada que sembrar todavía");
    }

    #[tokio::test]
    async fn una_base_ilegible_no_deja_una_coleccion_abierta_y_vacia() {
        // El tercero, y el que se comía el `Err`. Si esto devolviera una lista
        // vacía en vez de un error, `spawn_collection` registraría la colección
        // como abierta y el primer guardado escribiría encima de la base que la
        // persona tenía: la pérdida no se vería hasta el reinicio siguiente, con
        // la base ya pisada.
        let dir = DirDePrueba::nuevo("carga-ilegible");
        let archivo = dir.ruta().join("keyring.db");
        tokio::fs::write(&archivo, b"no se puede leer esto")
            .await
            .unwrap();
        let debajo_de_un_archivo = archivo.join("keyring.db");

        // Con `expect_err` haría falta `Debug` en `DiskLoad`, y `DiskLoad` lleva
        // las entradas: un pánico imprimiría el secreto de cada una. Un `match`
        // dice lo mismo.
        let error = match items_from_disk(&debajo_de_un_archivo, None).await {
            Err(e) => e,
            Ok(_) => panic!("una base que no se puede leer no puede sembrar una colección"),
        };

        // Y el error tiene que decir que fue la lectura, para que en el diario
        // no se confunda con una contraseña que no abre.
        assert!(
            error
                .to_string()
                .contains("no se pudo leer la base del llavero"),
            "el error tiene que nombrar la lectura: {error}"
        );
    }

    #[tokio::test]
    async fn una_base_que_no_se_puede_descifrar_no_impide_arrancar() {
        // El caso del medio, y deliberadamente **no** un error: la base del disco
        // está escrita con una contraseña y la de esta sesión todavía no llegó.
        // La colección se registra vacía y `aplicar` la carga en cuanto la
        // contraseña llegue por PAM o por el diálogo. Tratar esto como un fallo
        // dejaría el llavero sin colección durante toda la sesión.
        let dir = DirDePrueba::nuevo("carga-sin-descifrar");
        let ruta = dir.ruta().join("keyring.db");
        // Bytes que no son una base: da igual qué contraseña se pruebe, la base no
        // abre. Que la sesión tenga una o no ya no se prueba acá —eso lo decide
        // quien llama— sino que se pasa explícitamente y así los dos casos se
        // pueden provocar por separado.
        tokio::fs::write(&ruta, b"no soy una base cifrada")
            .await
            .unwrap();

        let carga = items_from_disk(&ruta, Some("cualquiera"))
            .await
            .expect("no poder descifrar todavía no es un fallo");

        assert!(
            carga.items.is_empty(),
            "sin abrir la base no hay entradas, pero la colección se registra igual"
        );
    }

    /// La colección del login, que es la que `aplicar` recarga.
    const COLECCION_DEL_LOGIN: &str = "/org/freedesktop/secrets/collection/login";

    /// La carrera que el bloqueo existe para cerrar, reproducida sin reloj ni
    /// suerte: el que guarda y el que desbloquea se arman el candado del estado en
    /// el orden que la hace perder.
    ///
    /// El que guarda es un `CreateItem` que ya pasó `ensure_unlocked` —o sea, ya
    /// no lo va a volver a preguntar— y llegó al candado antes que la carga. Se
    /// queda con él, y entonces fotografía la lista de entradas tal como está:
    /// la de antes de la carga, que en este caso es una vacía. Con la base de la
    /// persona en el disco, guardar esa vacía es la pérdida entera.
    ///
    /// Lo que evita la pérdida no es que el `CreateItem` pregunte otra vez —ya
    /// preguntó y le dijeron que sí— sino que en el momento en que puede mirar la
    /// lista, el bloqueo siga puesto. Por eso el bloqueo se levanta adentro del
    /// candado del estado y no antes: mientras este lo tiene, todavía no se levantó.
    ///
    /// Se comprueba por partes, y en este orden:
    ///
    /// 1. con el candado tomado por el que guarda, el bloqueo sigue puesto;
    /// 2. el `CreateItem` no puede persistir su foto de la lista vieja;
    /// 3. el archivo del disco sigue siendo byte a byte el de la persona;
    /// 4. una vez que la carga termina, el bloqueo se levanta y la lista es la del
    ///    disco, y ahí sí se puede guardar.
    #[tokio::test]
    async fn un_guardado_concurrente_al_desbloqueo_no_puede_pisar_la_base() {
        let _sesion = estado_de_la_sesion().lock().await;
        let dir = DirDePrueba::nuevo("carrera-desbloqueo");
        let ruta = dir.ruta().join("keyring.db");
        base_con_una_entrada(&ruta, "la-buena").await;
        let original = tokio::fs::read(&ruta)
            .await
            .expect("no se pudo leer la base");

        // El arranque que bloquea: hay base, la contraseña de la sesión no la abre.
        let carga = items_from_disk(&ruta, Some("la-mala"))
            .await
            .expect("no poder descifrar todavía no es un fallo");
        assert!(carga.undecrypted);
        seed_items(carga);
        assert!(writes_blocked().is_some(), "arranco bloqueado");

        // Llega la correcta: abre la base, pero la lista en memoria sigue vacía.
        let db = adopt_password(&ruta, "la-buena")
            .await
            .expect("una base legible no puede fallar al leerla")
            .expect("la contraseña correcta abre la base");

        // El estado real de la colección en esa situación: registrada y vacía.
        let estado = Arc::new(Mutex::new(KeyringState::new()));
        {
            let mut state = estado.lock().await;
            state.collections.insert(
                COLECCION_DEL_LOGIN.to_string(),
                CollectionInfo {
                    label: "Default collection".into(),
                    locked: false,
                    items: vec![],
                    created: 0,
                    modified: 0,
                },
            );
        }

        // El que guarda toma el candado del estado antes que la carga.
        let candado = estado.lock().await;

        // La carga arranca de verdad, en otra tarea, y se queda esperando este
        // mismo candado. Importa que sea de verdad y no una llamada después: la
        // ventana que hay que cerrar es la que existe **mientras** la carga corre
        // y todavía no cargó nada, y para mirarla hace falta que esté corriendo.
        let estado_para_cargar = estado.clone();
        let carga = tokio::spawn(async move {
            reload_collection(&estado_para_cargar, COLECCION_DEL_LOGIN, &db).await
        });
        // Un par de vueltas del runtime para que la tarea llegue hasta el candado
        // y se quede esperando ahí, que es lo que hace en producción cuando un
        // `CreateItem` se adelanta a la carga. Sin esto la prueba correría con la
        // carga todavía sin empezar, que es un estado que en producción no existe:
        // el `CreateItem` y el desbloqueo llegan juntos.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            !carga.is_finished(),
            "la carga tiene que estar corriendo y esperando el candado, no haber \\
             terminado ya: si terminó, esto no está probando la carrera"
        );

        // 1. Mientras el candado lo tiene el que guarda, la carga no pudo terminar,
        // y entonces el bloqueo tiene que seguir puesto.
        assert!(
            writes_blocked().is_some(),
            "el bloqueo se levantó antes de que la colección quedara cargada: \\
             entre las dos cosas hay una ventana en la que se puede guardar una \\
             lista que no es la del disco"
        );

        // 2. El `CreateItem` fotografía lo que ve —la lista vieja— y trata de
        // guardarlo. La contraseña está en memoria y ya pasó la comprobación, así
        // que lo único que lo frena es el bloqueo.
        let foto: Vec<ItemInfo> = candado.items.values().cloned().collect();
        assert!(
            foto.is_empty(),
            "antes de la carga la lista en memoria es la vieja: eso es lo que \\
             el que guarda photographía"
        );
        write_to(&ruta, &foto)
            .expect_err("una lista de antes de la carga no se puede guardar encima del disco");

        // 3. El archivo es el de la persona, intacto.
        assert_eq!(
            tokio::fs::read(&ruta)
                .await
                .expect("no se pudo leer la base"),
            original,
            "la base del disco tiene que seguir siendo la de la persona, byte a byte"
        );

        // 4. Suelto el candado: la carga entra y termina lo suyo.
        drop(candado);
        carga
            .await
            .expect("la carga no puede caerse: es la que deja el llavero servible");

        assert!(
            writes_blocked().is_none(),
            "cargada la colección, guardar tiene que estar permitido"
        );
        // Lo que una aplicación ve de la colección una vez desbloqueada: la
        // entrada de la persona, y no una colección que dice estar abierta y no
        // tiene nada. Se mira la colección y no el mapa de entradas porque esto es
        // lo que responde `Collection.Items` y lo que decide si un `GetSecret`
        // encuentra algo.
        {
            let state = estado.lock().await;
            let col = state
                .collections
                .get(COLECCION_DEL_LOGIN)
                .expect("la colección del login tiene que existir después de desbloquear");
            assert_eq!(
                col.items.len(),
                1,
                "la colección tiene que quedar con la entrada de la persona, no vacía"
            );
            assert!(
                state.items.contains_key(&col.items[0]),
                "la entrada que la colección anuncia tiene que estar cargada"
            );
        }

        // Y ahora sí se puede guardar, y no se pierde lo que ya estaba.
        let mut guardadas: Vec<ItemInfo> = {
            let state = estado.lock().await;
            state.items.values().cloned().collect()
        };
        guardadas.push(entrada(b"el secreto nuevo"));
        write_to(&ruta, &guardadas).expect("con la colección cargada se guarda");
        let guardado = crypto::decrypt_database(
            &tokio::fs::read(&ruta)
                .await
                .expect("no se pudo leer la base"),
            "la-buena",
        )
        .expect("lo guardado se tiene que poder abrir con la contraseña de la persona");
        assert_eq!(
            guardado.items.len(),
            2,
            "la de la persona no se perdió al guardar"
        );
        assert_eq!(guardado.items[0].secret, b"el secreto de la persona");
    }

    /// El estado del que dependen las pruebas de escritura es del proceso entero:
    /// la contraseña maestra vive en un `OnceLock` y el bloqueo también, y las
    /// pruebas de un mismo binario corren como hilos de un mismo proceso.
    ///
    /// Es lo mismo que hace falta con el contador de `unlock_attempts`, y por el
    /// mismo motivo. El candado es el de tokio y no uno de `std` porque las
    /// pruebas son async: uno de `std` tomado a lo largo de un `.await` bloquea
    /// el hilo del runtime, que es justo lo que se está cuidando acá.
    pub(crate) fn estado_de_la_sesion() -> &'static Mutex<()> {
        static ESTADO: OnceLock<Mutex<()>> = OnceLock::new();
        ESTADO.get_or_init(|| Mutex::new(()))
    }

    /// Escribe una base de verdad, con una entrada, cifrada con `password`.
    ///
    /// Con `crypto::encrypt_database` y no con `write_to`, que es lo que se está
    /// probando: hace falta una base que no haya pasado por el camino que puede
    /// estar bloqueado.
    async fn base_con_una_entrada(ruta: &std::path::Path, password: &str) {
        let db = crypto::KeyringDatabase {
            format: PORTAL_NAMESPACE_FORMAT,
            items: vec![crypto::SecretItem {
                label: "la que estaba".into(),
                attributes: HashMap::from([("app".to_string(), "de-prueba".to_string())]),
                secret: b"el secreto de la persona".to_vec(),
            }],
        };
        let datos = crypto::encrypt_database(&db, password).expect("no se pudo cifrar la base");
        tokio::fs::write(ruta, datos)
            .await
            .expect("no se pudo escribir la base");
    }

    /// Una entrada nueva, como la que dejaría una aplicación al guardar.
    fn entrada(secret: &[u8]) -> ItemInfo {
        ItemInfo {
            label: "la nueva".into(),
            attributes: HashMap::new(),
            secret: secret.to_vec(),
            content_type: "text/plain".into(),
            created: 0,
            modified: 0,
        }
    }

    /// Lo mismo que carga una colección: una entrada de la base, como queda en
    /// memoria.
    fn entrada_de_la_base(si: &crypto::SecretItem) -> ItemInfo {
        ItemInfo {
            label: si.label.clone(),
            attributes: si.attributes.clone(),
            secret: si.secret.clone(),
            content_type: "text/plain".into(),
            created: 0,
            modified: 0,
        }
    }

    /// El arranque que perdía datos: hay una base con la contraseña de la persona,
    /// la sesión arranca con otra, y lo primero que hace la sesión es guardar.
    ///
    /// Antes de esto, ese arranque producía una colección vacía **y abierta**, y
    /// el primer guardado escribía esa vacía encima de la base. La pérdida no se
    /// veía hasta el reinicio siguiente, con el archivo ya pisado y sin forma de
    /// saber qué se perdió.
    #[tokio::test]
    async fn una_contrasena_que_no_abre_la_base_no_puede_escribir_sobre_ella() {
        let _sesion = estado_de_la_sesion().lock().await;
        let dir = DirDePrueba::nuevo("escritura-bloqueada");
        let ruta = dir.ruta().join("keyring.db");
        base_con_una_entrada(&ruta, "la-buena").await;
        let original = tokio::fs::read(&ruta)
            .await
            .expect("no se pudo leer la base");

        // El arranque: hay base y la contraseña de la sesión no la abre.
        let carga = items_from_disk(&ruta, Some("la-mala"))
            .await
            .expect("no poder descifrar todavía no es un fallo");
        assert!(
            carga.items.is_empty(),
            "sin abrir la base no hay entradas en memoria"
        );
        assert!(
            carga.undecrypted,
            "esto es una base que existe y que esta sesión no abrió"
        );

        // Sembrar la colección con eso deja la escritura bloqueada.
        let items = seed_items(carga);
        let motivo = writes_blocked().expect("con la base sin abrir no se puede guardar");
        assert!(
            motivo.contains("descifrar"),
            "el error tiene que decir por qué no se guardó: {motivo}"
        );

        // Y una modificación no llega a la base que la persona tenía.
        let error =
            write_to(&ruta, &items).expect_err("no se puede escribir sobre una base sin abrir");
        assert!(
            error.contains("no se escribió nada"),
            "el error tiene que decir que no se escribió: {error}"
        );
        // El alta se rechaza antes de tocar nada en memoria: una entrada a medio
        // crear sería encontrada después por el mismo cliente.
        ensure_unlocked().expect_err("un alta tiene que rechazarse antes de tocar nada");
        assert_eq!(
            tokio::fs::read(&ruta)
                .await
                .expect("no se pudo leer la base"),
            original,
            "la base del disco tiene que seguir siendo la de la persona, byte a byte"
        );

        // La contraseña correcta abre la base. Ojo con qué NO hace: abrir la base
        // no levanta el bloqueo por sí solo, porque en este punto lo que hay en
        // memoria sigue siendo la lista vacía de recién arriba. Si lo levantara,
        // un `CreateItem` que entrara entre acá y la carga guardaría esa vacía
        // encima del archivo. Eso es lo que comprueba la prueba de la carrera.
        let db = adopt_password(&ruta, "la-buena")
            .await
            .expect("una base legible no puede fallar al leerla")
            .expect("la contraseña de la persona abre su base");
        assert_eq!(
            db.items.len(),
            1,
            "la base de la persona tiene su entrada y hay que verla"
        );
        assert!(
            writes_blocked().is_some(),
            "abrir la base no alcanza para poder guardar: la lista en memoria \\
             todavía no es su contenido"
        );

        // Ahora sí, y en el orden que corresponde: primero se carga la colección
        // —que es lo que levanta el bloqueo— y después se puede guardar.
        let estado = Arc::new(Mutex::new(KeyringState::new()));
        reload_collection(&estado, COLECCION_DEL_LOGIN, &db).await;

        assert!(
            writes_blocked().is_none(),
            "con la colección cargada se vuelve a poder guardar"
        );
        // Y lo que se guarda es lo que quedó cargado, no la vacía de antes.
        let mut guardadas: Vec<ItemInfo> = {
            let state = estado.lock().await;
            state.items.values().cloned().collect()
        };
        assert_eq!(
            guardadas.len(),
            1,
            "la carga tiene que haber repuesto la entrada de la persona"
        );
        guardadas.push(entrada(b"el secreto nuevo"));
        write_to(&ruta, &guardadas).expect("con la base abierta se guarda");
        let guardado = crypto::decrypt_database(
            &tokio::fs::read(&ruta)
                .await
                .expect("no se pudo leer la base"),
            "la-buena",
        )
        .expect("lo guardado se tiene que poder abrir con la contraseña de la persona");
        assert_eq!(
            guardado.items.len(),
            2,
            "la de la persona sigue ahí y la nueva también"
        );
        assert_eq!(guardado.items[1].secret, b"el secreto nuevo");
    }

    /// El arranque que **no** es un fallo: todavía no hay contraseña maestra, y
    /// la que corresponde llega al iniciar sesión.
    ///
    /// Es el caso que no se puede tapar con el anterior. Si se bloqueara la
    /// escritura acá, el llavero de nadie se podría volver a abrir: la contraseña
    /// llega después, y mientras no llegue no hay ni base descifrada ni motivo
    /// para negarle nada a nadie.
    #[tokio::test]
    async fn un_arranque_sin_contrasena_deja_la_coleccion_vacia_y_no_cierra_el_llavero() {
        let _sesion = estado_de_la_sesion().lock().await;
        let dir = DirDePrueba::nuevo("arranque-en-frio");
        let ruta = dir.ruta().join("keyring.db");
        base_con_una_entrada(&ruta, "la-buena").await;

        // Sin contraseña: la colección se registra igual, vacía.
        let carga = items_from_disk(&ruta, None)
            .await
            .expect("esperar la contraseña no es un fallo");
        assert!(carga.items.is_empty(), "todavía no hay nada sembrado");
        assert!(
            !carga.undecrypted,
            "no se intentó abrir la base: no hay nada que lamentar ni que bloquear"
        );

        let _items = seed_items(carga);
        assert!(
            writes_blocked().is_none(),
            "un arranque sin contraseña no puede bloquear el llavero de la persona"
        );

        // Y cuando la contraseña llega, abre la base y el llavero se vuelve a
        // poder usar. Es el camino que `aplicar` toma al iniciar sesión: la
        // contraseña abre la base y la carga la deja servible.
        let db = adopt_password(&ruta, "la-buena")
            .await
            .expect("una base legible no puede fallar al leerla")
            .expect("la contraseña del inicio de sesión abre la base");
        assert_eq!(
            db.items.len(),
            1,
            "la entrada de la persona se cargó al desbloquear"
        );

        let estado = Arc::new(Mutex::new(KeyringState::new()));
        reload_collection(&estado, COLECCION_DEL_LOGIN, &db).await;
        assert!(
            writes_blocked().is_none(),
            "desbloquear tiene que dejar el llavero escribible, o no habría \\
             desbloqueo que sirviera de nada"
        );

        // Guardar vuelve a estar permitido, y lo que ya estaba no se pierde.
        let mut guardadas: Vec<ItemInfo> = {
            let state = estado.lock().await;
            state.items.values().cloned().collect()
        };
        guardadas.push(entrada(b"el secreto nuevo"));
        write_to(&ruta, &guardadas).expect("después de desbloquear se vuelve a guardar");
        let guardado = crypto::decrypt_database(
            &tokio::fs::read(&ruta)
                .await
                .expect("no se pudo leer la base"),
            "la-buena",
        )
        .expect("lo guardado se tiene que poder abrir con la contraseña de la persona");
        assert_eq!(
            guardado.items.len(),
            2,
            "la de la persona no se perdió al guardar"
        );
        assert_eq!(guardado.items[0].secret, b"el secreto de la persona");
        assert_eq!(guardado.items[1].secret, b"el secreto nuevo");
    }

    // ── Control de acceso por ítem (#24) ────────────────────────

    /// Un ítem del almacén de cuentas, con el atributo que lo marca como protegido.
    fn entrada_protegida(secret: &[u8]) -> ItemInfo {
        ItemInfo {
            attributes: HashMap::from([(
                ATRIBUTO_ESQUEMA.to_string(),
                ACCOUNTS_STORE_SCHEMA.to_string(),
            )]),
            ..entrada(secret)
        }
    }

    /// El bug: `vasak-keyring` es un Secret Service estándar, así que cualquier
    /// proceso de la sesión —un navegador, un script, un `.desktop` mal puesto—
    /// podía pedir la clave del almacén cifrado y abrir la base. El cifrado
    /// protege en reposo, no contra código que corre como la misma persona.
    ///
    /// Lo que decide esto no es el nombre de la conexión sino el ejecutable del
    /// proceso que pregunta: el nombre de la conexión se lo elige el llamador,
    /// y por lo tanto no prueba nada.
    #[test]
    fn un_item_protegido_no_se_le_entrega_a_un_proceso_no_autorizado() {
        let item = entrada_protegida(b"la clave del almacen");

        assert!(
            !access_allowed(&item, &[]),
            "un proceso que no es el sincronizador no puede leer el item protegido: \
             el llavero lo entregaba a cualquiera"
        );
    }

    /// El caso que no puede romperse para tapar el anterior: el control es por
    /// ítem, no una negación general. Si esto fallara, el navegador, el cliente
    /// de correo y el resto de las aplicaciones que hoy andan bien se quedarían
    /// sin llavero, y el arreglo de un agujero sería romper el escritorio.
    #[test]
    fn un_item_sin_proteger_se_sigue_entregando_a_cualquier_proceso() {
        let item = entrada("la contraseña del navegador".as_bytes());

        assert!(
            access_allowed(&item, &[]),
            "el control es sobre el item protegido, no sobre el llavero entero"
        );
    }

    /// El otro lado del mismo control: el sincronizador de cuentas tiene que poder
    /// leer lo suyo. Si esto fallara, el arreglo del #24 sería apagarle el
    /// almacén a la única aplicación que lo debe usar.
    #[test]
    fn el_proceso_autorizado_si_puede_leer_el_item_protegido() {
        let item = entrada_protegida(b"la clave del almacen");

        assert!(
            access_allowed(&item, &[ACCOUNTS_SYNC_GUARD]),
            "el sincronizador de cuentas es el que puede leer el almacen"
        );
    }

    /// Un atributo con otro valor no es el esquema protegido, aunque se parezca.
    ///
    /// El filtro es una pertenencia exacta al conjunto `PROTECTED_SCHEMAS`: si
    /// fuera un `contains` o un prefijo, cualquier aplicación que se Vie con
    /// `ar.net.vasak.os.AccountsStoreBackup` quedaría protegida por accidente —o,
    /// al revés, se le negaría su propia clave sin que nadie entienda por qué.
    #[test]
    fn un_esquema_que_solo_se_parece_al_protegido_no_lo_es() {
        let parecidos = [
            "ar.net.vasak.os.AccountsStore2",
            "ar.net.vasak.os.accountsstore",
            "ar.net.vasak.os.AccountsStore ",
            "com.otro.Programa",
        ];
        for esquema in parecidos {
            let item = ItemInfo {
                attributes: HashMap::from([(ATRIBUTO_ESQUEMA.to_string(), esquema.to_string())]),
                ..entrada(b"secreto")
            };
            assert!(
                access_allowed(&item, &[]),
                "`{esquema}` no es el esquema protegido y no puede quedar bloqueado"
            );
        }
    }

    /// Un ítem con el esquema de la clave S/MIME.
    fn entrada_smime(secret: &[u8]) -> ItemInfo {
        ItemInfo {
            attributes: HashMap::from([(ATRIBUTO_ESQUEMA.to_string(), SMIME_SCHEMA.to_string())]),
            ..entrada(secret)
        }
    }

    /// El bug que cierra el esquema nuevo: antes la puerta era una igualdad
    /// contra el esquema del almacén, así que una clave privada S/MIME guardada
    /// con su propio esquema no era «protegida» y se le entregaba a cualquier
    /// proceso de la sesión.
    #[test]
    fn la_clave_smime_no_se_le_entrega_a_un_proceso_no_autorizado() {
        let item = entrada_smime(b"la clave privada smime");

        assert!(
            item_guard(&item).is_some(),
            "el esquema S/MIME tiene que contar como protegido"
        );
        assert!(
            !access_allowed(&item, &[]),
            "un proceso que no es el sincronizador no puede leer la clave S/MIME"
        );
    }

    /// El camino feliz del esquema nuevo: la puerta es la misma, así que el
    /// sincronizador sigue entrando.
    #[test]
    fn el_proceso_autorizado_si_puede_leer_la_clave_smime() {
        assert!(access_allowed(
            &entrada_smime(b"la clave privada smime"),
            &[ACCOUNTS_SYNC_GUARD]
        ));
    }

    /// Los dos esquemas protegidos, por separado: agregar el de S/MIME no le
    /// saca nada al del almacén, y ninguno protege al otro por accidente.
    #[test]
    fn los_dos_esquemas_protegidos_siguen_protegidos() {
        assert!(!access_allowed(&entrada_protegida(b"almacen"), &[]));
        assert!(!access_allowed(&entrada_smime(b"smime"), &[]));
        assert!(access_allowed(
            &entrada_protegida(b"almacen"),
            &[ACCOUNTS_SYNC_GUARD]
        ));
        assert!(access_allowed(
            &entrada_smime(b"smime"),
            &[ACCOUNTS_SYNC_GUARD]
        ));
    }

    /// Lo mismo que `un_esquema_que_solo_se_parece_al_protegido_no_lo_es`, para
    /// el esquema nuevo: la pertenencia es por elemento exacto, no por prefijo
    /// ni por `contains`. Con `contains`, `SmimeKeyX` quedaría protegido.
    #[test]
    fn un_esquema_que_solo_se_parece_al_smime_no_queda_protegido() {
        let parecidos = [
            "ar.net.vasak.os.SmimeKeyX",
            "ar.net.vasak.os.SmimeKey ",
            "ar.net.vasak.os.smimekey",
            "ar.net.vasak.os.Smime",
            "ar.net.vasak.os.SmimeKey.Backup",
            "ar.net.vasak.os.AccountsStore ar.net.vasak.os.SmimeKey",
            "",
        ];
        for esquema in parecidos {
            let item = ItemInfo {
                attributes: HashMap::from([(ATRIBUTO_ESQUEMA.to_string(), esquema.to_string())]),
                ..entrada(b"secreto")
            };
            assert!(
                access_allowed(&item, &[]),
                "`{esquema}` no pertenece al conjunto protegido y no puede quedar bloqueado"
            );
        }
    }

    /// Regresión de #64: sin la entrada en `PROTECTED_SCHEMAS`, la clave privada
    /// OpenPGP (y su passphrase) no tenía puerta y la leía cualquier proceso.
    #[test]
    fn la_clave_pgp_solo_la_lee_el_sincronizador() {
        let item = ItemInfo {
            attributes: HashMap::from([(ATRIBUTO_ESQUEMA.to_string(), PGP_SCHEMA.to_string())]),
            ..entrada(b"la clave privada pgp")
        };

        assert!(
            item_guard(&item).is_some(),
            "el esquema PgpKey tiene que contar como protegido"
        );
        assert!(
            !access_allowed(&item, &[]),
            "un proceso que no es el sincronizador no puede leer la clave PGP"
        );
        assert!(access_allowed(&item, &[ACCOUNTS_SYNC_GUARD]));
    }

    /// Un ítem sin `xdg:schema` tampoco es un problema, y esto importa porque es
    /// lo que tiene la mayoría: el `CreateItem` de cualquier aplicación trae lo
    /// que la aplicación quiera, y la mayoría no trae nada.
    #[test]
    fn un_item_sin_el_atributo_de_esquema_no_queda_bloqueado() {
        let item = ItemInfo {
            attributes: HashMap::from([("otra-cosa".to_string(), "lo-que-sea".to_string())]),
            ..entrada(b"secreto")
        };

        assert!(
            access_allowed(&item, &[]),
            "sin el atributo no hay nada que proteger"
        );
    }

    /// El nombre del error es parte del contrato, no un detalle interno.
    ///
    /// Un cliente que recibe `org.freedesktop.DBus.Error.AccessDenied` —el
    /// nombre que dice la especificación— puede decir «este programa no tiene
    /// permiso» y seguir andando. Si volviera a salir `org.freedesktop.Secret.Error.Failed`,
    /// el cliente vería un fallo genérico y una clave protegida se confundiría
    /// con un llavero roto.
    #[test]
    fn el_negativo_usa_el_nombre_de_error_del_estandar() {
        let nombre = <SecretError as zbus::DBusError>::name(&SecretError::AccessDenied);

        assert_eq!(
            nombre.as_str(),
            "org.freedesktop.DBus.Error.AccessDenied",
            "el cliente tiene que poder distinguir un permiso denegado de un llavero roto"
        );
    }

    /// Y ese mismo error se distingue de `IsLocked`, que significa otra cosa y
    /// trae una acción distinta: desbloquear y reintentar.
    ///
    /// Si los dos salieran con el mismo nombre, un cliente que no puede leer la
    /// clave por permiso le preguntaría a la persona su contraseña de nuevo, para
    /// siempre, sin que eso sirva de nada.
    #[test]
    fn el_permiso_denegado_no_se_confunde_con_el_llavero_bloqueado() {
        let denegado = <SecretError as zbus::DBusError>::name(&SecretError::AccessDenied);
        let error_bloqueado = SecretError::IsLocked("bloqueada".into());
        let bloqueado = <SecretError as zbus::DBusError>::name(&error_bloqueado);

        assert_ne!(
            denegado.as_str(),
            bloqueado.as_str(),
            "el bloqueo se resuelve desbloquear; el permiso, no"
        );
    }

    /// El mismo bug, pero por el camino que de verdad lo exercise un atacante:
    /// una llamada `GetSecret` de verdad, por el bus, contra el demonio de verdad.
    ///
    /// La prueba de `access_allowed` comprobaría una función; ésta comprueba el
    /// método. La diferencia importa porque lo que estaba roto no era la regla,
    /// era que `GetSecret` no la llamaba —y una función correcta que nadie invoca
    /// deja el agujero abierto con la suite en verde—.
    ///
    /// El cliente es el proceso de la prueba, y su ejecutable no es
    /// `/usr/bin/vasak-accounts-sync`, así que es exactamente el caso que tiene
    /// que ser negativo.
    #[tokio::test]
    async fn leer_un_secreto_protegido_por_dbus_no_se_le_concede() {
        // El mutex va primero: la contraseña maestra y el estado de la sesion son
        // del proceso entero, y una prueba que corra en paralelo las pisa.
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let (demonio, cliente) = llavero_con_item_protegido().await;
        let _demonio = demonio;
        let sesion = OwnedObjectPath::try_from(SESION).unwrap();

        let error = llamar(&cliente, ITEM, IFACE_ITEM, "GetSecret", &(&sesion,))
            .await
            .expect_err(
                "un item protegido no se le entrega a un proceso que no es el sincronizador",
            );

        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.AccessDenied",
            "y se dice con el nombre del estándar, no con un fallo genérico"
        );
    }

    /// Lo que el control **no** puede hacer, comprobado por el mismo camino.
    ///
    /// El ítem de al lado no está protegido y se tiene que leer igual. Si el
    /// filtro fuera «todo ítem del login» o «toda consulta de este cliente»,
    /// esta prueba lo diría —y el síntoma del otro lado sería que ningún programa
    /// del escritorio pudiera volver a guardar una contraseña—.
    #[tokio::test]
    async fn el_control_no_toca_los_items_sin_proteger() {
        // El mutex va primero: la contraseña maestra y el estado de la sesion son
        // del proceso entero, y una prueba que corra en paralelo las pisa.
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let (demonio, cliente) = llavero_con_item_protegido().await;
        let _demonio = demonio;
        let sesion = OwnedObjectPath::try_from(SESION).unwrap();

        llamar(&cliente, ITEM_COMUN, IFACE_ITEM, "GetSecret", &(&sesion,))
            .await
            .expect("un item sin proteger se sigue leyendo: el control es por item");
    }

    /// `GetSecrets` con una lista mezclada devuelve la parte que sí se puede leer
    /// y omite la protegida, en vez de un mapa vacío o de cortar la llamada.
    ///
    /// El motivo de que sea el mapa parcial y no un error es que es el contrato
    /// que ya tiene: las colecciones bloqueadas hacen exactamente esto desde
    /// siempre, y `GetSecrets` es lo que usan las aplicaciones que guardan varios
    /// secretos juntos. Si pasara a error, un solo ítem protegido en la lista
    /// rompería a todos los clientes de una vez.
    #[tokio::test]
    async fn get_secrets_omite_el_protegido_y_sigue_devolviendo_el_resto() {
        // El mutex va primero: la contraseña maestra y el estado de la sesion son
        // del proceso entero, y una prueba que corra en paralelo las pisa.
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let (demonio, cliente) = llavero_con_item_protegido().await;
        let _demonio = demonio;
        let sesion = OwnedObjectPath::try_from(SESION).unwrap();
        let pedidos = vec![
            OwnedObjectPath::try_from(ITEM).unwrap(),
            OwnedObjectPath::try_from(ITEM_COMUN).unwrap(),
        ];

        let respuesta = llamar(
            &cliente,
            SERVICIO,
            IFACE_SERVICIO,
            "GetSecrets",
            &(&pedidos, &sesion),
        )
        .await
        .expect("una lista con un item protegido se responde con la parte legible");
        let mapa: HashMap<OwnedObjectPath, SecretStruct> =
            respuesta.body().deserialize().expect("respuesta");

        assert!(
            !mapa.contains_key(&OwnedObjectPath::try_from(ITEM).unwrap()),
            "el item protegido no puede aparecer en el mapa"
        );
        assert!(
            mapa.contains_key(&OwnedObjectPath::try_from(ITEM_COMUN).unwrap()),
            "el item sin proteger sí tiene que estar: `GetSecrets` devuelve la parte que puede"
        );
    }

    /// El ejecutable se compara por la ruta entera, no por el nombre ni por un
    /// prefijo.
    ///
    /// Con un `starts_with`, `/usr/bin/vasak-accounts-sync.malicioso` pasaba por
    /// el sincronizador. Con un `ends_with` o una comparación contra el nombre
    /// pelado, alcanzaba con un binario con el mismo nombre en otro directorio.
    /// Esta prueba llama a la comparación real —no a las constantes— justamente
    /// porque una versión anterior suya comparaba `ACCOUNTS_SYNC_EXECUTABLE` contra
    /// sí mismo y daba verde aunque el código usara `starts_with`.
    #[test]
    fn un_ejecutable_que_solo_se_parece_al_autorizado_no_lo_es() {
        let parecidos = [
            "/usr/bin/vasak-accounts-sync.malicioso",
            "/usr/bin/vasak-accounts-sync2",
            "/usr/bin/vasak-accounts-syn",
            "/tmp/vasak-accounts-sync",
            "/usr/local/bin/vasak-accounts-sync",
            "vasak-accounts-sync",
            "",
        ];

        for ejecutable in parecidos {
            assert!(
                !is_expected_executable(ejecutable, ACCOUNTS_SYNC_EXECUTABLE),
                "`{ejecutable}` no es el sincronizador y no puede pasar por él"
            );
        }
    }

    /// Y el otro lado, que es el que hace que el sistema ande: el binario real
    /// tiene que pasar, o el almacén cifrado se queda sin quien lo abra.
    #[test]
    fn el_ejecutable_del_sincronizador_es_autorizado() {
        assert!(
            is_expected_executable(ACCOUNTS_SYNC_EXECUTABLE, ACCOUNTS_SYNC_EXECUTABLE),
            "el sincronizador de cuentas tiene que poder leer el almacen"
        );
    }

    /// El binario que la puerta exige tiene que ser el que la máquina realmente
    /// tiene.
    ///
    /// Sin esto, cambiar el nombre o el lugar del binario rompe el control en
    /// silencio: el almacen deja de abrirse y no hay ningun error en ningun lado,
    /// porque lo que falla es una negacion —que es exactamente la clase de
    /// fallo que no se ve. El sintoma es «el almacen de cuentas se rompio» y
    /// nada mas. Lo mismo que ya hace `portal_secret` con su ejecutable, y por
    /// el mismo motivo.
    ///
    /// Sin el binario instalado en ninguna parte —el caso del runner del CI, que
    /// no es una maquina de VasakOS— no hay nada que comparar y se dice.
    #[test]
    fn el_sincronizador_instalado_esta_donde_la_puerta_lo_busca() {
        let rutas = rutas_del_sincronizador_instaladas();
        if rutas.is_empty() {
            println!(
                "se salta: en esta máquina no hay vasak-accounts-sync, así que no hay \
                 ejecutable real contra el que comparar"
            );
            return;
        }

        // Que alguna coincida y no que todas: lo que importa es que la puerta
        // deje entrar al sincronizador de verdad, no que rechace a un segundo
        // binario igual que alguien tenga instalado al lado.
        let aceptadas: Vec<&PathBuf> = rutas
            .iter()
            .filter(|ruta| {
                is_expected_executable(ruta.to_str().unwrap_or_default(), ACCOUNTS_SYNC_EXECUTABLE)
            })
            .collect();

        assert!(
            !aceptadas.is_empty(),
            "la puerta sólo acepta a {ACCOUNTS_SYNC_EXECUTABLE} y el sincronizador de esta máquina \
             está en {rutas:?}: hay que cambiar ACCOUNTS_SYNC_EXECUTABLE, o el almacen de cuentas \
             no se va a poder abrir nunca y no va a haber ningún error que lo diga"
        );
    }

    /// Dónde puede estar un `vasak-accounts-sync` instalado.
    ///
    /// **Se busca en todos los lugares donde un paquete lo pondría, no sólo en el
    /// que dice la constante.** Una versión anterior de la prueba de arriba
    /// miraba `Path::new(ACCOUNTS_SYNC_EXECUTABLE).is_file()` y se saltaba si no
    /// estaba: con la constante desactualizada no encuentra nada ahí, se salta,
    /// y da verde —que es el mismo salto que casi se lleva por delante la del
    /// portal—. Buscar el binario de verdad y compararlo es lo único que
    /// detecta una mudanza.
    ///
    /// Las rutas vuelven **resueltas**, sin enlaces, porque lo que se compara en
    /// producción es `/proc/<pid>/exe`, que es el ejecutable real.
    fn rutas_del_sincronizador_instaladas() -> BTreeSet<PathBuf> {
        const NOMBRE: &str = "vasak-accounts-sync";

        let mut candidatas = vec![PathBuf::from(ACCOUNTS_SYNC_EXECUTABLE)];
        if let Some(path) = std::env::var_os("PATH") {
            candidatas.extend(std::env::split_paths(&path).map(|dir| dir.join(NOMBRE)));
        }
        candidatas.extend(
            [
                "/usr/bin",
                "/usr/lib",
                "/usr/libexec",
                "/usr/local/bin",
                "/usr/local/libexec",
            ]
            .into_iter()
            .map(|dir| PathBuf::from(dir).join(NOMBRE)),
        );

        candidatas
            .into_iter()
            .filter(|candidata| candidata.is_file())
            .filter_map(|candidata| candidata.canonicalize().ok())
            .collect()
    }

    /// Lo que el kernel le cuelga a un binario que se actualizó con el proceso
    /// corriendo no puede hacer que la puerta le cierre al proceso legítimo.
    ///
    /// Es el fallo que motivó `SUFIJO_DE_BORRADO`: con `pacman -Syu` y la unidad
    /// del sincronizador viva, el inodo viejo sigue ejecutándose y `readlink`
    /// devuelve la ruta con `" (deleted)"` pegado. La comparación exacta daba
    /// `false`, y el proceso que sí tenía derecho se quedaba sin almacen.
    ///
    /// La prueba arma el caso de verdad —copia un binario, lo borra mientras
    /// corre— en vez de escribir la cadena a mano, porque lo que se comprueba es
    /// que el kernel la ponga así. Si algún día `/usr/bin/sleep` no estuviera
    /// donde se espera, se dice y se salta en vez de dar un falso verde.
    #[tokio::test]
    async fn un_binario_borrado_en_caliente_sigue_siendo_reconocido() {
        let dir = DirDePrueba::nuevo("borrado-en-caliente");
        let ruta = dir.ruta().join("sincronizador-de-prueba");
        if std::fs::copy("/usr/bin/sleep", &ruta).is_err() {
            println!("se salta: no hay un binario que copiar en esta máquina");
            return;
        }

        let mut hijo = tokio::process::Command::new(&ruta)
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .expect("no se pudo arrancar el binario de prueba");
        let pid = hijo.id().expect("el proceso no tiene pid");

        // El archivo tiene que estar ahí *mientras corre*, que es el estado en
        // que lo pone un `pacman -Syu`.
        let con_archivo = ejecutable_de(pid).expect("el proceso tiene que estar corriendo");
        assert!(
            con_archivo.ends_with("sincronizador-de-prueba"),
            "la ruta tiene que ser la del archivo que se arrancó, no {con_archivo}"
        );

        std::fs::remove_file(&ruta).expect("no se pudo borrar el binario en caliente");

        // Y ahora la puerta tiene que dejarlo entrar igual. El nombre de la
        // ruta es el del archivo más el adorno del kernel.
        let sin_archivo = ejecutable_de(pid).expect("el proceso sigue corriendo");
        assert_eq!(
            sin_archivo, con_archivo,
            "con el archivo borrado en caliente la ruta tiene que seguir siendo la misma, \
             no {:?} — si cambia, `ejecutable_de` tiene que estar sacando otra cosa y esta \
             prueba no está probando lo que dice",
            sin_archivo
        );
        let _ = hijo.kill().await;
    }

    /// Y la comparación de la puerta, sobre esa misma ruta, tiene que dar lo
    /// mismo antes y después del adorno.
    ///
    /// El reparto importa: el adorno se saca en `ejecutable_de`, no en
    /// `is_expected_executable`. Por eso esta prueba compone las dos como lo hace el
    /// camino real —limpiar y después comparar— en vez de pasarle la ruta con
    /// el adorno a la puerta: si el adorno se sacara en el lugar equivocado, esta
    /// forma de probarlo no se enteraría.
    #[test]
    fn el_adorno_de_borrado_no_altera_la_comparacion_de_la_puerta() {
        let con_adorno = format!("{ACCOUNTS_SYNC_EXECUTABLE}{SUFIJO_DE_BORRADO}");

        assert!(
            is_expected_executable(sin_adorno_de_borrado(&con_adorno), ACCOUNTS_SYNC_EXECUTABLE),
            "una actualización del sistema no le puede cerrar el almacen al sincronizador \
             legítimo: `pacman` borra el archivo mientras el proceso sigue corriendo, y el \
             kernel cuelga el adorno a la ruta"
        );
        // Y quitar el adorno no abre la puerta de al lado: la comparación sigue
        // siendo exacta contra la ruta entera, que es lo que impide que un
        // `...-sync.malicioso` pase por el sincronizador.
        assert!(
            !is_expected_executable(
                sin_adorno_de_borrado(&format!(
                    "{ACCOUNTS_SYNC_EXECUTABLE}.malicioso{SUFIJO_DE_BORRADO}"
                )),
                ACCOUNTS_SYNC_EXECUTABLE
            ),
            "quitar el adorno no puede convertir un nombre parecido en el sincronizador"
        );
    }

    /// Y una ruta que no tiene el adorno sale igual, porque si no, el `unwrap_or`
    /// del medio estaría devolviendo algo distinto de lo que entró.
    #[test]
    fn una_ruta_sin_el_adorno_sale_igual_que_entra() {
        for ruta in ["/usr/bin/vasak-accounts-sync", "/usr/bin/otro", ""] {
            assert_eq!(sin_adorno_de_borrado(ruta), ruta, "no había nada que sacar");
        }
    }

    /// Una ruta que es **sólo** el adorno se queda vacía, y eso es lo correcto:
    /// el kernel no devuelve nunca una cosa así, y un `unwrap_or(ruta)` que
    /// devolviera la ruta entera haría que `is_expected_executable` comparara contra
    /// `" (deleted)"` —que no es el sincronizador, así que no abriría nada—.
    /// Se anota para que el cambio de `unwrap_or` a otra cosa se piense.
    #[test]
    fn una_ruta_que_es_solo_el_adorno_queda_vacia() {
        assert_eq!(sin_adorno_de_borrado(SUFIJO_DE_BORRADO), "");
    }

    /// El esquema protegido y el atributo que lo marca tienen que ser los mismos
    /// que usa `vasak-accounts`, y no una copia aproximada.
    ///
    /// El llavero no importa `SCHEMA` de ningún lado: son dos números parejos que
    /// hay que mantener iguales a mano. Si el sincronizador guardara con un
    /// esquema distinto, esta comparación seguiría dando verde acá y la clave
    /// seguiría saliendo para cualquiera. Lo que se puede comprobar sin la otra
    /// mitad del sistema es que el valor sea el declarado.
    #[test]
    fn el_esquema_protegido_es_el_del_almacen_de_cuentas() {
        assert_eq!(
            ACCOUNTS_STORE_SCHEMA, "ar.net.vasak.os.AccountsStore",
            "este valor tiene que coincidir con store::key::SCHEMA de vasak-accounts"
        );
        assert_eq!(
            ATRIBUTO_ESQUEMA, "xdg:schema",
            "este es el atributo por el que se marca el esquema"
        );
    }

    #[test]
    fn the_database_hangs_off_the_data_directory() {
        assert_eq!(
            keyring_path_under(Some(PathBuf::from("/home/pato/.local/share"))),
            Some(PathBuf::from(
                "/home/pato/.local/share/vasak-keyring/keyring.db"
            ))
        );
    }

    #[test]
    fn a_relative_base_is_refused_rather_than_guessed() {
        // This is the bug this replaced. A relative or empty base made the
        // database land next to wherever the daemon happened to be started, and
        // `spawn_unlock_prompt` then reported no keyring at all — so a user with
        // stored credentials looked like a fresh install.
        //
        // Empty, bare name, `./` and `../`: the bare name is the one that slips
        // through when only the empty case is remembered.
        for relative in ["", "share", "./share", "../share"] {
            assert_eq!(
                keyring_path_under(Some(PathBuf::from(relative))),
                None,
                "a base of {relative:?} must not produce a path"
            );
        }
    }

    #[test]
    fn no_base_means_no_path() {
        assert_eq!(keyring_path_under(None), None);
    }

    // ── La puerta del almacén, con el bus detrás ──────────────────
    //
    // Tenía el mismo problema que la del portal y por lo mismo: con la unidad en
    // un namespace de usuario propio, `/proc/<pid>/exe` del sincronizador daba
    // `EACCES`, el `.ok()` se lo tragaba, y la puerta —que era sólo el
    // ejecutable— le negaba el almacén al propio sincronizador. No a un atacante:
    // al cliente legítimo, siempre. Y el servicio viene `disabled`, así que no se
    // notó. El arreglo de fondo está en la unidad; acá la puerta pasa a pedir
    // también el nombre, y ninguna de las dos condiciones alcanza sola.
    //
    // Va en dos capas porque fallan distinto. La de las pruebas puras llama a
    // `owns_name_and_executable` con las respuestas ya resueltas: comprueba la regla.
    // La de abajo monta un bus falso detrás del cliente y deja que corra el
    // código de verdad: comprueba que la regla se llegue a formular. Un `if` que
    // devuelve `false` siempre compila, pasa todas las pruebas de la función que
    // llama, y deja al sistema exactamente igual de roto que antes.

    /// La conexión del sincronizador en el bus de la sesión.
    const DEL_SINCRONIZADOR: &str = ":1.42";
    /// Una conexión que no es la del sincronizador.
    const DE_UN_IMPOSTOR: &str = ":1.99";

    /// El ejecutable de este mismo proceso de pruebas, que es el único que una
    /// prueba puede hacer pasar por el sincronizador: `/usr/bin/vasak-accounts-sync`
    /// no está en la máquina que corre la prueba.
    fn ejecutable_propio() -> String {
        ejecutable_de(std::process::id()).expect("esta prueba puede leerse a sí misma")
    }

    /// Lo que el demonio contestó, en el tipo que el resto de las pruebas espera.
    ///
    /// Un error de método vuelve como un mensaje, y no como un `Err` de la
    /// llamada: como la respuesta se lee de un `MessageStream` —porque el emisor
    /// va escrito a mano y `call_method` no lo pone— no hay nadie a quien
    /// `call_method` le devuelva el error. El nombre del error se arma como
    /// `MethodError` porque es lo que produce `call_method` de verdad, y así
    /// [`nombre_del_error`] sirve para las dos formas de hacer la llamada.
    fn como_resultado(mensaje: zbus::Message) -> zbus::Result<zbus::Message> {
        match mensaje.header().message_type() {
            zbus::message::Type::MethodReturn => Ok(mensaje),
            zbus::message::Type::Error => {
                // El nombre del error está en la cabecera; el cuerpo es un solo
                // string con la descripción.
                let nombre = mensaje
                    .header()
                    .error_name()
                    .expect("un error de D-Bus tiene nombre")
                    .to_string();
                let texto: String = mensaje
                    .body()
                    .deserialize()
                    .expect("el cuerpo de un error es un string");
                Err(zbus::Error::MethodError(
                    zbus::names::ErrorName::try_from(nombre)
                        .expect("el nombre del error del bus")
                        .into(),
                    Some(texto),
                    mensaje,
                ))
            }
            otro => panic!("un `GetSecret` no puede contestar con {otro:?}"),
        }
    }

    /// Un `GetSecret` con el emisor que se le ponga en la cabecera. Ver
    /// [`test_bus::armar`] para por qué el emisor va a mano.
    fn peticion(emisor: Option<&str>) -> zbus::Message {
        peticion_de(ITEM, emisor)
    }

    /// Lo mismo, para el ítem que se quiera.
    fn peticion_de(item: &str, emisor: Option<&str>) -> zbus::Message {
        let sesion = OwnedObjectPath::try_from(SESION).expect("la sesión de la prueba");
        test_bus::armar(item, IFACE_ITEM, "GetSecret", emisor, &(&sesion,))
    }

    /// El llavero de la prueba con un bus falso detrás.
    ///
    /// `duenia` y `pid` son las dos respuestas del bus, y `None` en cualquiera de
    /// las dos es una respuesta de verdad y no una ausencia: `duenia: None` es el
    /// `NameHasNoOwner` que contesta un bus cuando nadie tomó el nombre, y
    /// `pid: None` es el error que contesta cuando no conoce la conexión.
    struct Almacen {
        demonio: zbus::Connection,
        cliente: zbus::Connection,
        preguntados: Arc<Mutex<Vec<String>>>,
        /// El ejecutable que el demonio de la prueba espera del sincronizador.
        esperado: String,
        /// El estado del demonio, para mirar lo que quedó sin pasar por el bus.
        estado: Arc<Mutex<KeyringState>>,
    }

    impl Almacen {
        /// Con el ejecutable de producción como el esperado: nada de lo que
        /// corre en la prueba lo tiene, así que por acá no entra nadie.
        async fn nuevo(duenia: Option<&str>, pid: Option<u32>) -> Self {
            Self::con(duenia, pid, ACCOUNTS_SYNC_EXECUTABLE).await
        }

        /// Con este mismo proceso haciendo de sincronizador: el pid es el
        /// propio y su ejecutable es el esperado. Es la única forma de recorrer
        /// el camino que acepta.
        async fn con_el_sincronizador_propio(duenia: Option<&str>) -> Self {
            Self::con(duenia, Some(std::process::id()), &ejecutable_propio()).await
        }

        async fn con(duenia: Option<&str>, pid: Option<u32>, esperado: &str) -> Self {
            let (demonio, cliente, preguntados, estado) =
                llavero_con_item_protegido_y_bus(Some(BusFalso::nuevo(duenia, pid)), esperado)
                    .await;
            Almacen {
                demonio,
                cliente,
                preguntados,
                esperado: esperado.to_owned(),
                estado,
            }
        }

        /// Lo que contesta la puerta del almacén para un pedido de `emisor`.
        ///
        /// Se la llama directo y no por `GetSecret` porque mirar la puerta por sí
        /// sola esconde los rechazos que vienen de otro lado: una sesión cerrada,
        /// una colección bloqueada, un ítem que no existe.
        async fn puerta(&self, emisor: Option<&str>) -> bool {
            let peticion = peticion(emisor);
            caller_is_authorized(
                &self.demonio,
                &peticion.header(),
                ACCOUNTS_SYNC_BUS_NAME,
                &self.esperado,
            )
            .await
        }

        /// Un `GetSecret` de punta a punta: entra por el bus, lo decide el
        /// demonio, y lo que se mira es el mensaje que volvió.
        async fn pedir_secreto(&self, emisor: Option<&str>) -> zbus::Result<zbus::Message> {
            self.pedir_secreto_de(ITEM, emisor).await
        }

        /// Lo mismo, para el ítem que se quiera.
        async fn pedir_secreto_de(
            &self,
            item: &str,
            emisor: Option<&str>,
        ) -> zbus::Result<zbus::Message> {
            let peticion = peticion_de(item, emisor);
            let serial = peticion.header().primary().serial_num();

            let mut salientes = zbus::MessageStream::from(&self.cliente);
            self.cliente
                .send(&peticion)
                .await
                .expect("no se pudo mandar el GetSecret");
            como_resultado(test_bus::primera_respuesta(&mut salientes, serial).await)
        }

        /// Cualquier método, con el emisor que se le ponga en la cabecera.
        async fn llamar_como<B>(
            &self,
            emisor: &str,
            ruta: &str,
            iface: &str,
            metodo: &str,
            cuerpo: &B,
        ) -> zbus::Result<zbus::Message>
        where
            B: serde::Serialize + zbus::zvariant::DynamicType,
        {
            let peticion = test_bus::armar(ruta, iface, metodo, Some(emisor), cuerpo);
            let serial = peticion.header().primary().serial_num();
            let mut salientes = zbus::MessageStream::from(&self.cliente);
            self.cliente
                .send(&peticion)
                .await
                .unwrap_or_else(|e| panic!("no se pudo mandar {metodo}: {e}"));
            como_resultado(test_bus::primera_respuesta(&mut salientes, serial).await)
        }

        /// Por qué nombres se le preguntó al bus, en orden.
        async fn preguntados(&self) -> Vec<String> {
            self.preguntados.lock().await.clone()
        }
    }

    // ── La regla, sin bus ──

    /// Con el nombre y el binario real, entra: si no, el almacén cifrado se
    /// queda sin quien lo abra.
    #[test]
    fn el_sincronizador_con_su_nombre_y_su_binario_entra() {
        assert!(
            owns_name_and_executable(
                DEL_SINCRONIZADOR,
                Some(DEL_SINCRONIZADOR),
                Some(ACCOUNTS_SYNC_EXECUTABLE),
                ACCOUNTS_SYNC_EXECUTABLE
            ),
            "la conexión del sincronizador, con el nombre y con el binario, tiene que poder leer \
             el almacén: una puerta que rechaza esto no abre nada"
        );
    }

    /// El nombre solo no alcanza: sin ejecutable legible no entra nadie, tampoco
    /// quien tiene el nombre.
    ///
    /// Es la decisión que separa esta puerta de la que tuvo este PR en su primera
    /// versión, donde un `None` acá dejaba pasar. El servicio viene `disabled`,
    /// así que `ar.net.vasak.os.AccountsSync` casi siempre está libre y lo toma
    /// cualquiera que llegue primero; el ejecutable no se finge.
    #[test]
    fn sin_ejecutable_no_entra_ni_quien_tiene_el_nombre() {
        assert!(!owns_name_and_executable(
            DEL_SINCRONIZADOR,
            Some(DEL_SINCRONIZADOR),
            None,
            ACCOUNTS_SYNC_EXECUTABLE
        ));
    }

    /// Tener el nombre y ejecutar otra cosa no alcanza: es exactamente el caso
    /// de quien tomó el nombre antes que el sincronizador.
    #[test]
    fn el_nombre_con_otro_ejecutable_no_entra() {
        for otro in [
            "/usr/bin/python3",
            "/tmp/vasak-accounts-sync",
            "/usr/bin/vasak-accounts-sync.malicioso",
        ] {
            assert!(
                !owns_name_and_executable(
                    DEL_SINCRONIZADOR,
                    Some(DEL_SINCRONIZADOR),
                    Some(otro),
                    ACCOUNTS_SYNC_EXECUTABLE
                ),
                "con el nombre del sincronizador y el ejecutable {otro} no se entra"
            );
        }
    }

    /// Y el binario bueno sin el nombre tampoco: la conexión que pide tiene que
    /// ser la que tiene tomado el nombre.
    #[test]
    fn el_binario_bueno_sin_el_nombre_no_entra() {
        assert!(!owns_name_and_executable(
            DE_UN_IMPOSTOR,
            Some(DEL_SINCRONIZADOR),
            Some(ACCOUNTS_SYNC_EXECUTABLE),
            ACCOUNTS_SYNC_EXECUTABLE
        ));
        assert!(!owns_name_and_executable(
            DE_UN_IMPOSTOR,
            None,
            Some(ACCOUNTS_SYNC_EXECUTABLE),
            ACCOUNTS_SYNC_EXECUTABLE
        ));
    }

    // ── La puerta, con el bus falso ──

    /// El caso del bug, con bus: el sincronizador entra.
    ///
    /// Con el nombre tomado por la misma conexión que pide, y su ejecutable
    /// legible y siendo el esperado. Es lo que la puerta no dejaba pasar nunca
    /// mientras la unidad tuvo un namespace de usuario propio.
    #[tokio::test]
    async fn el_sincronizador_entra() {
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        assert!(
            almacen.puerta(Some(DEL_SINCRONIZADOR)).await,
            "el bus dice que {DEL_SINCRONIZADOR} tiene {ACCOUNTS_SYNC_BUS_NAME} y su ejecutable \
             es el esperado: tiene que entrar, o el almacén cifrado no lo abre nadie"
        );
    }

    /// El nombre que decide se le pregunta al bus, y es el del sincronizador.
    ///
    /// Lo que se mira es el nombre que salió por el cable: una errata en la
    /// constante no se ve en el resultado de la llamada, se ve en quién puede
    /// leer, que es peor.
    #[tokio::test]
    async fn el_nombre_que_decide_es_el_del_sincronizador() {
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        assert!(!almacen.puerta(Some(DE_UN_IMPOSTOR)).await);

        let preguntados = almacen.preguntados().await;
        assert!(
            !preguntados.is_empty() && preguntados.iter().all(|n| n == ACCOUNTS_SYNC_BUS_NAME),
            "la puerta tiene que preguntar sólo por {ACCOUNTS_SYNC_BUS_NAME} y preguntó por \
             {preguntados:?}: con otro nombre se le abre a quien lo tenga y se le cierra al \
             sincronizador"
        );
    }

    /// Sin ejecutable legible no entra, aunque tenga el nombre.
    ///
    /// Al revés de la primera versión de este arreglo, que dejaba pasar al dueño
    /// del nombre cuando `/proc/<pid>/exe` no se podía leer.
    #[tokio::test]
    async fn sin_ejecutable_legible_no_entra_ni_el_duenio_del_nombre() {
        let almacen = Almacen::nuevo(Some(DEL_SINCRONIZADOR), Some(pid_inexistente())).await;

        assert!(
            !almacen.puerta(Some(DEL_SINCRONIZADOR)).await,
            "no se puede leer el ejecutable de {DEL_SINCRONIZADOR}: tener \
             {ACCOUNTS_SYNC_BUS_NAME} solo no alcanza"
        );
    }

    /// Un pid que el bus no da tampoco es un sí: sin pid no hay ejecutable, y
    /// sin ejecutable no se entra. Es lo que CodeRabbit marcó en la primera
    /// versión, donde cualquier error de la lectura dejaba decidir al nombre.
    #[tokio::test]
    async fn un_pid_que_el_bus_no_da_no_entra() {
        let almacen = Almacen::nuevo(Some(DEL_SINCRONIZADOR), None).await;

        assert!(
            !almacen.puerta(Some(DEL_SINCRONIZADOR)).await,
            "si el bus no da el pid de la conexión no se sabe qué ejecuta, y eso es un no"
        );
    }

    /// El nombre no tapa al ejecutable: con el nombre, el ejecutable legible y
    /// no siendo el del sincronizador, no entra.
    #[tokio::test]
    async fn el_nombre_bueno_con_otro_ejecutable_no_entra() {
        // El pid es el de la propia prueba, así que el ejecutable se lee y es el
        // binario de pruebas; el esperado es el de producción.
        let almacen = Almacen::nuevo(Some(DEL_SINCRONIZADOR), Some(std::process::id())).await;

        assert!(
            !almacen.puerta(Some(DEL_SINCRONIZADOR)).await,
            "con el nombre del sincronizador pero el ejecutable {} no se entra",
            ejecutable_propio()
        );
    }

    /// Un impostor sin el nombre no entra, aunque su ejecutable sea el esperado.
    #[tokio::test]
    async fn un_impostor_con_el_nombre_de_otro_no_entra() {
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        assert!(
            !almacen.puerta(Some(DE_UN_IMPOSTOR)).await,
            "el bus dice que {DEL_SINCRONIZADOR} tiene el nombre del sincronizador y el pedido \
             viene de {DE_UN_IMPOSTOR}: no le abre el almacén"
        );
    }

    /// Nadie tiene el nombre ⇒ nadie entra: el sincronizador no está andando.
    #[tokio::test]
    async fn sin_duena_del_nombre_no_entra_nadie() {
        let almacen = Almacen::con_el_sincronizador_propio(None).await;

        assert!(!almacen.puerta(Some(DEL_SINCRONIZADOR)).await);
        assert!(!almacen.puerta(Some(DE_UN_IMPOSTOR)).await);
    }

    /// Que el `NameHasNoOwner` del bus sea una respuesta y no un fallo, también
    /// para esta puerta: las dos pasan por [`crate::portal_secret::dueno_de`], y
    /// una prueba que sólo mirara una dejaría a la otra descubrirlo en producción.
    #[tokio::test]
    async fn un_nombre_sin_duena_es_una_respuesta_y_no_un_fallo() {
        let almacen = Almacen::nuevo(None, Some(pid_inexistente())).await;

        let duenia = crate::portal_secret::dueno_de(&almacen.demonio, ACCOUNTS_SYNC_BUS_NAME)
            .await
            .expect("`NameHasNoOwner` es la respuesta del bus, no una pregunta que salió mal");

        assert_eq!(duenia, None);
    }

    /// Una cabecera sin emisor no entra, y ni siquiera se le pregunta al bus.
    #[tokio::test]
    async fn una_cabecera_sin_emisor_no_entra() {
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        assert!(!almacen.puerta(None).await);
        assert!(
            almacen.preguntados().await.is_empty(),
            "sin emisor con qué comparar, preguntarle al bus no dice nada"
        );
    }

    // ── De punta a punta, por `GetSecret` ──

    /// El sincronizador lee su clave del almacén cifrado con un `GetSecret`.
    ///
    /// La cadena entera: cabecera con emisor, ida y vuelta al bus por el nombre,
    /// pid que el bus atribuye, `/proc/<pid>/exe`, `access_allowed`, y la
    /// respuesta con la clave adentro.
    ///
    /// La sesión abierta no es un detalle del andamiaje: `get_secret` comprueba el
    /// bloqueo **antes** del control de acceso, así que sin contraseña maestra el
    /// `GetSecret` cortaría con `IsLocked` sin que la puerta se mirara nunca.
    #[tokio::test]
    async fn el_sincronizador_recibe_el_secreto_del_almacen_por_dbus() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        let respuesta = almacen
            .pedir_secreto(Some(DEL_SINCRONIZADOR))
            .await
            .expect("el sincronizador tiene que poder leer su propia clave por `GetSecret`");
        let (secreto,): (SecretStruct,) = respuesta
            .body()
            .deserialize()
            .expect("la respuesta de `GetSecret` no se entiende");

        assert!(
            secreto.value == b"la clave del almacen",
            "lo que llega tiene que ser la clave de verdad"
        );
        assert_eq!(secreto.session.as_str(), SESION);
    }

    /// Y por el mismo camino, quien tiene el nombre pero no el ejecutable no la
    /// saca: es el caso de quien tomó el nombre antes que el sincronizador.
    #[tokio::test]
    async fn el_duenio_del_nombre_sin_el_ejecutable_no_recibe_el_secreto_por_dbus() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen = Almacen::nuevo(Some(DEL_SINCRONIZADOR), Some(std::process::id())).await;

        let error = almacen
            .pedir_secreto(Some(DEL_SINCRONIZADOR))
            .await
            .expect_err("el almacén cifrado no se le entrega a quien sólo tiene el nombre");

        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.AccessDenied",
            "y se dice con el nombre del estándar, no con un fallo genérico"
        );
    }

    /// Y un impostor sin el nombre tampoco.
    #[tokio::test]
    async fn un_impostor_no_recibe_el_secreto_del_almacen_por_dbus() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        let error = almacen
            .pedir_secreto(Some(DE_UN_IMPOSTOR))
            .await
            .expect_err("el almacén cifrado no se le entrega a una conexión sin el nombre");

        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.AccessDenied"
        );

        // Y la pregunta que viajó por el bus fue por el nombre del sincronizador.
        let preguntados = almacen.preguntados().await;
        assert!(
            !preguntados.is_empty() && preguntados.iter().all(|n| n == ACCOUNTS_SYNC_BUS_NAME),
            "en un `GetSecret` de verdad la puerta tiene que preguntar por \
             {ACCOUNTS_SYNC_BUS_NAME}, y preguntó por {preguntados:?}"
        );
    }

    /// Una contraseña común se entrega sin preguntar nada del sincronizador.
    ///
    /// La puerta es sólo para los ítems del almacén. Correrla en cada lectura le
    /// cobraba a cada contraseña del navegador dos idas y vueltas al bus, una
    /// lectura de `/proc` y una línea de «se rechaza la lectura de un ítem del
    /// almacén» en el diario, para un pedido que igual se entregaba. Lo marcó
    /// CodeRabbit.
    #[tokio::test]
    async fn una_contrasena_comun_no_pasa_por_la_puerta_del_almacen() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen = Almacen::nuevo(Some(DEL_SINCRONIZADOR), Some(pid_inexistente())).await;

        let respuesta = almacen
            .pedir_secreto_de(ITEM_COMUN, Some(DE_UN_IMPOSTOR))
            .await
            .expect("una contraseña común se le entrega a cualquier proceso de la sesión");
        let (secreto,): (SecretStruct,) = respuesta
            .body()
            .deserialize()
            .expect("la respuesta de `GetSecret` no se entiende");
        assert!(secreto.value == b"la contrasena del navegador");

        assert!(
            almacen.preguntados().await.is_empty(),
            "para un ítem que no es del almacén no hay que preguntarle al bus quién tiene \
             {ACCOUNTS_SYNC_BUS_NAME}"
        );
    }

    /// Lo mismo por `GetSecrets`: una lista de contraseñas comunes no pregunta
    /// por el sincronizador, y una que incluye la clave del almacén sí.
    #[tokio::test]
    async fn get_secrets_consulta_la_puerta_solo_si_hay_un_item_del_almacen() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen = Almacen::nuevo(Some(DEL_SINCRONIZADOR), Some(pid_inexistente())).await;
        let sesion = OwnedObjectPath::try_from(SESION).expect("la sesión de la prueba");

        let pedir = |items: Vec<&str>| {
            let items: Vec<OwnedObjectPath> = items
                .into_iter()
                .map(|i| OwnedObjectPath::try_from(i).expect("ruta del ítem"))
                .collect();
            test_bus::armar(
                SERVICIO,
                IFACE_SERVICIO,
                "GetSecrets",
                Some(DE_UN_IMPOSTOR),
                &(items, &sesion),
            )
        };

        let mut salientes = zbus::MessageStream::from(&almacen.cliente);
        let comunes = pedir(vec![ITEM_COMUN]);
        let serial = comunes.header().primary().serial_num();
        almacen
            .cliente
            .send(&comunes)
            .await
            .expect("mandar GetSecrets");
        let respuesta = test_bus::primera_respuesta(&mut salientes, serial).await;
        let secretos: HashMap<OwnedObjectPath, SecretStruct> = respuesta
            .body()
            .deserialize()
            .expect("la respuesta de GetSecrets");
        assert_eq!(secretos.len(), 1, "la contraseña común se entrega");
        assert!(
            almacen.preguntados().await.is_empty(),
            "sin ítems del almacén en la lista no hay que preguntar por {ACCOUNTS_SYNC_BUS_NAME}"
        );

        let con_el_almacen = pedir(vec![ITEM_COMUN, ITEM]);
        let serial = con_el_almacen.header().primary().serial_num();
        almacen
            .cliente
            .send(&con_el_almacen)
            .await
            .expect("mandar GetSecrets");
        let respuesta = test_bus::primera_respuesta(&mut salientes, serial).await;
        let secretos: HashMap<OwnedObjectPath, SecretStruct> = respuesta
            .body()
            .deserialize()
            .expect("la respuesta de GetSecrets");
        assert_eq!(
            secretos.len(),
            1,
            "a un impostor se le entrega la común y se le omite la del almacén"
        );
        assert!(
            !almacen.preguntados().await.is_empty(),
            "con un ítem del almacén en la lista la puerta se consulta"
        );
    }

    /// La regla que `Collection.Delete` vuelve a mirar con el candado tomado:
    /// una colección es del almacén si tiene **algún** ítem con su esquema, y
    /// deja de serlo cuando ya no tiene ninguno.
    #[test]
    fn una_coleccion_es_del_almacen_si_guarda_algun_item_suyo() {
        let item = |protegido: bool| ItemInfo {
            label: "x".into(),
            attributes: if protegido {
                HashMap::from([(
                    ATRIBUTO_ESQUEMA.to_string(),
                    ACCOUNTS_STORE_SCHEMA.to_string(),
                )])
            } else {
                HashMap::new()
            },
            secret: Vec::new(),
            content_type: "text/plain".into(),
            created: 0,
            modified: 0,
        };
        let mut state = KeyringState::new();
        state.collections.insert(
            "/c".into(),
            CollectionInfo {
                label: "c".into(),
                locked: false,
                items: vec!["/c/items/0".into()],
                created: 0,
                modified: 0,
            },
        );
        state.items.insert("/c/items/0".into(), item(false));
        assert!(collection_guards(&state, "/c").is_empty());
        assert!(collection_guards(&state, "/no-existe").is_empty());

        // El sincronizador guarda su clave mientras la puerta iba al bus.
        state.items.insert("/c/items/1".into(), item(true));
        state
            .collections
            .get_mut("/c")
            .expect("la colección")
            .items
            .push("/c/items/1".into());
        assert!(!collection_guards(&state, "/c").is_empty());
    }

    /// Las pruebas no escriben nunca en el llavero de quien las corre.
    ///
    /// Una prueba de escritura que deja pasar lo que no debe —una puerta rota,
    /// o saboteada a propósito para ver que la prueba falla— llega a `save_db`.
    /// Si eso apunta al llavero real, la prueba lo reescribe con sus ítems y su
    /// contraseña. Pasó una vez; ver `keyring_path`.
    #[test]
    fn las_pruebas_no_apuntan_al_llavero_real() {
        let ruta = keyring_path().expect("en las pruebas siempre hay ruta");
        assert!(
            ruta.starts_with(std::env::temp_dir()),
            "en las pruebas la base tiene que ir a un directorio temporal, y va a {}",
            ruta.display()
        );
        if let Some(real) = keyring_path_under(dirs::data_dir()) {
            assert_ne!(
                ruta, real,
                "la ruta de las pruebas no puede ser la del llavero real"
            );
        }
    }

    // ── Lo que rodea a la clave: escribirla, borrarla, encontrarla ──
    //
    // `GetSecret` estaba cerrado desde #24, pero lo demás no: con `CreateItem`
    // y `replace`, `SetSecret` o los borrados, un proceso cualquiera **elegía**
    // la clave con la que se abre la base (#29), y con `SearchItems` y
    // `Attributes` encontraba el ítem para hacerlo (#30).
    //
    // Las escrituras que la puerta deja pasar se prueban con la sesión
    // **cerrada**: el autorizado recibe `IsLocked` —pasó la puerta y no escribió
    // nada— y el que no, `AccessDenied`. Con la sesión abierta, una escritura
    // que pasa iría a la base de quien corre la prueba.

    /// Las propiedades de un ítem que alguien pide crear, con el esquema del
    /// almacén o sin él.
    fn propiedades(protegido: bool) -> HashMap<String, Value<'static>> {
        propiedades_con_esquema(protegido.then_some(ACCOUNTS_STORE_SCHEMA))
    }

    /// Lo mismo, con el esquema que se quiera (o ninguno).
    fn propiedades_con_esquema(esquema: Option<&str>) -> HashMap<String, Value<'static>> {
        let mut atributos = HashMap::from([("account_id".to_string(), "abc".to_string())]);
        if let Some(esquema) = esquema {
            atributos.insert(ATRIBUTO_ESQUEMA.to_string(), esquema.to_string());
        }
        HashMap::from([
            (
                "org.freedesktop.Secret.Item.Label".to_string(),
                Value::from("elegida por quien llama"),
            ),
            (
                "org.freedesktop.Secret.Item.Attributes".to_string(),
                Value::from(atributos),
            ),
        ])
    }

    /// Un secreto en claro, en la sesión de la prueba.
    fn secreto(valor: &str) -> SecretStruct {
        SecretStruct {
            session: OwnedObjectPath::try_from(SESION).expect("la sesión de la prueba"),
            parameters: Vec::new(),
            value: valor.as_bytes().to_vec(),
            content_type: "text/plain".into(),
        }
    }

    /// Lo que devuelve `GetSecret` del ítem del almacén al sincronizador: la
    /// forma de ver, después de un intento, que la clave sigue siendo la de
    /// antes.
    async fn clave_del_almacen(almacen: &Almacen) -> Vec<u8> {
        let respuesta = almacen
            .pedir_secreto(Some(DEL_SINCRONIZADOR))
            .await
            .expect("el sincronizador lee su clave");
        let (secreto,): (SecretStruct,) = respuesta.body().deserialize().expect("GetSecret");
        secreto.value
    }

    #[tokio::test]
    async fn un_impostor_no_reemplaza_la_clave_con_create_item() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        let error = almacen
            .llamar_como(
                DE_UN_IMPOSTOR,
                COLECCION_DEL_LOGIN,
                IFACE_COLECCION,
                "CreateItem",
                &(propiedades(true), secreto(&"a".repeat(64)), true),
            )
            .await
            .expect_err("un proceso cualquiera no crea ítems con el esquema del almacén");
        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.AccessDenied"
        );

        assert!(
            clave_del_almacen(&almacen).await == b"la clave del almacen",
            "la clave tiene que seguir siendo la de antes"
        );
    }

    #[tokio::test]
    async fn un_impostor_tampoco_planta_una_clave_sin_replace() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _cerrada = sesion_cerrada();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        let error = almacen
            .llamar_como(
                DE_UN_IMPOSTOR,
                COLECCION_DEL_LOGIN,
                IFACE_COLECCION,
                "CreateItem",
                &(propiedades(true), secreto(&"a".repeat(64)), false),
            )
            .await
            .expect_err("sin replace tampoco: el sincronizador podría encontrar ése primero");
        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
    }

    #[tokio::test]
    async fn el_sincronizador_si_crea_su_clave() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _cerrada = sesion_cerrada();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        let error = almacen
            .llamar_como(
                DEL_SINCRONIZADOR,
                COLECCION_DEL_LOGIN,
                IFACE_COLECCION,
                "CreateItem",
                &(propiedades(true), secreto(&"a".repeat(64)), true),
            )
            .await
            .expect_err("con la sesión cerrada no se escribe");
        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.Secret.Error.IsLocked",
            "el sincronizador pasa la puerta: lo único que lo frena es que el llavero está cerrado"
        );
    }

    /// `CreateItem` con el esquema S/MIME, de punta a punta: un impostor recibe
    /// `AccessDenied` (sin la pertenencia al conjunto recibiría `IsLocked`, que
    /// es lo que se le contesta a quien pasa la puerta) y el sincronizador pasa.
    #[tokio::test]
    async fn crear_una_clave_smime_es_solo_del_sincronizador() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _cerrada = sesion_cerrada();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        for (emisor, espera) in [
            (DE_UN_IMPOSTOR, "org.freedesktop.DBus.Error.AccessDenied"),
            (DEL_SINCRONIZADOR, "org.freedesktop.Secret.Error.IsLocked"),
        ] {
            for replace in [true, false] {
                let error = almacen
                    .llamar_como(
                        emisor,
                        COLECCION_DEL_LOGIN,
                        IFACE_COLECCION,
                        "CreateItem",
                        &(
                            propiedades_con_esquema(Some(SMIME_SCHEMA)),
                            secreto("la clave privada smime"),
                            replace,
                        ),
                    )
                    .await
                    .expect_err("con la sesión cerrada no se escribe");
                assert_eq!(
                    nombre_del_error(&error),
                    espera,
                    "CreateItem S/MIME de {emisor} con replace={replace}"
                );
            }
        }
    }

    /// `SearchItems` no le muestra la clave S/MIME a un impostor y se la muestra
    /// al sincronizador, igual que con el ítem del almacén.
    #[tokio::test]
    async fn search_items_no_le_muestra_la_clave_smime_a_un_impostor() {
        const ITEM_SMIME: &str = "/org/freedesktop/secrets/collection/login/items/9";
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;
        {
            let mut estado = almacen.estado.lock().await;
            estado
                .collections
                .get_mut(COLECCION_DEL_LOGIN)
                .expect("la colección de la prueba")
                .items
                .push(ITEM_SMIME.to_string());
            estado.items.insert(
                ITEM_SMIME.to_string(),
                ItemInfo {
                    label: "la clave smime".into(),
                    ..entrada_smime(b"la clave privada smime")
                },
            );
        }
        let todos: HashMap<String, String> = HashMap::new();

        for (emisor, espera_la_clave) in [(DE_UN_IMPOSTOR, false), (DEL_SINCRONIZADOR, true)] {
            let respuesta = almacen
                .llamar_como(
                    emisor,
                    COLECCION_DEL_LOGIN,
                    IFACE_COLECCION,
                    "SearchItems",
                    &(&todos,),
                )
                .await
                .expect("Collection.SearchItems");
            let rutas: Vec<OwnedObjectPath> = respuesta.body().deserialize().expect("rutas");
            let rutas: Vec<&str> = rutas.iter().map(|r| r.as_str()).collect();
            assert!(rutas.contains(&ITEM_COMUN), "{emisor} ve la común");
            assert_eq!(
                rutas.contains(&ITEM_SMIME),
                espera_la_clave,
                "Collection.SearchItems de {emisor}: {rutas:?}"
            );
        }
    }

    #[tokio::test]
    async fn crear_un_item_comun_no_pasa_por_la_puerta() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _cerrada = sesion_cerrada();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        let error = almacen
            .llamar_como(
                DE_UN_IMPOSTOR,
                COLECCION_DEL_LOGIN,
                IFACE_COLECCION,
                "CreateItem",
                &(propiedades(false), secreto("la del navegador"), true),
            )
            .await
            .expect_err("con la sesión cerrada no se escribe");
        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.Secret.Error.IsLocked"
        );
        assert!(
            almacen.preguntados().await.is_empty(),
            "un ítem sin el esquema del almacén no le pregunta nada al bus"
        );
    }

    #[tokio::test]
    async fn un_impostor_no_cambia_la_clave_con_set_secret() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        let error = almacen
            .llamar_como(
                DE_UN_IMPOSTOR,
                ITEM,
                IFACE_ITEM,
                "SetSecret",
                &(secreto(&"a".repeat(64)),),
            )
            .await
            .expect_err("un proceso cualquiera no cambia la clave del almacén");
        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        assert!(clave_del_almacen(&almacen).await == b"la clave del almacen");
    }

    #[tokio::test]
    async fn el_sincronizador_si_pasa_la_puerta_de_set_secret() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _cerrada = sesion_cerrada();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        let error = almacen
            .llamar_como(
                DEL_SINCRONIZADOR,
                ITEM,
                IFACE_ITEM,
                "SetSecret",
                &(secreto(&"a".repeat(64)),),
            )
            .await
            .expect_err("con la sesión cerrada no se escribe");
        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.Secret.Error.IsLocked"
        );
    }

    #[tokio::test]
    async fn un_impostor_no_borra_la_clave() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        let error = almacen
            .llamar_como(DE_UN_IMPOSTOR, ITEM, IFACE_ITEM, "Delete", &())
            .await
            .expect_err("un proceso cualquiera no borra la clave del almacén");
        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        assert!(clave_del_almacen(&almacen).await == b"la clave del almacen");
    }

    #[tokio::test]
    async fn un_impostor_no_borra_la_coleccion_que_guarda_la_clave() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        let error = almacen
            .llamar_como(
                DE_UN_IMPOSTOR,
                COLECCION_DEL_LOGIN,
                IFACE_COLECCION,
                "Delete",
                &(),
            )
            .await
            .expect_err("borrar la colección se llevaría la clave");
        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        assert!(clave_del_almacen(&almacen).await == b"la clave del almacen");
    }

    /// `SearchItems` de la colección y del servicio, con `{}`: el impostor ve
    /// la contraseña común y no el ítem del almacén; el sincronizador, los dos.
    #[tokio::test]
    async fn search_items_no_le_muestra_el_almacen_a_un_impostor() {
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;
        let todos: HashMap<String, String> = HashMap::new();

        for (emisor, espera_el_almacen) in [(DE_UN_IMPOSTOR, false), (DEL_SINCRONIZADOR, true)] {
            let respuesta = almacen
                .llamar_como(
                    emisor,
                    COLECCION_DEL_LOGIN,
                    IFACE_COLECCION,
                    "SearchItems",
                    &(&todos,),
                )
                .await
                .expect("Collection.SearchItems");
            let rutas: Vec<OwnedObjectPath> = respuesta.body().deserialize().expect("rutas");
            let rutas: Vec<&str> = rutas.iter().map(|r| r.as_str()).collect();
            assert!(
                rutas.contains(&ITEM_COMUN),
                "{emisor} ve la contraseña común"
            );
            assert_eq!(
                rutas.contains(&ITEM),
                espera_el_almacen,
                "Collection.SearchItems de {emisor}: {rutas:?}"
            );

            let respuesta = almacen
                .llamar_como(emisor, SERVICIO, IFACE_SERVICIO, "SearchItems", &(&todos,))
                .await
                .expect("Service.SearchItems");
            let (abiertos, cerrados): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) =
                respuesta.body().deserialize().expect("rutas");
            let rutas: Vec<&str> = abiertos
                .iter()
                .chain(cerrados.iter())
                .map(|r| r.as_str())
                .collect();
            assert!(rutas.contains(&ITEM_COMUN));
            assert_eq!(
                rutas.contains(&ITEM),
                espera_el_almacen,
                "Service.SearchItems de {emisor}: {rutas:?}"
            );
        }
    }

    #[tokio::test]
    async fn buscar_contrasenas_comunes_no_pasa_por_la_puerta() {
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;
        // Nada del almacén tiene un `account_id` que no exista.
        let ninguno = HashMap::from([("url".to_string(), "https://ejemplo".to_string())]);

        almacen
            .llamar_como(
                DE_UN_IMPOSTOR,
                SERVICIO,
                IFACE_SERVICIO,
                "SearchItems",
                &(&ninguno,),
            )
            .await
            .expect("Service.SearchItems");
        assert!(almacen.preguntados().await.is_empty());
    }

    /// `Attributes` y `Label` del ítem del almacén, por `Properties.Get`: al
    /// impostor, no; al sincronizador, sí; y los de una contraseña común, a
    /// cualquiera. `GetAll` pasa por los mismos getters.
    #[tokio::test]
    async fn las_propiedades_del_almacen_se_describen_solo_al_sincronizador() {
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        for propiedad in ["Attributes", "Label"] {
            let error = almacen
                .llamar_como(
                    DE_UN_IMPOSTOR,
                    ITEM,
                    IFACE_PROPIEDADES,
                    "Get",
                    &(IFACE_ITEM, propiedad),
                )
                .await
                .expect_err("al impostor no se le describe el ítem del almacén");
            assert_eq!(
                nombre_del_error(&error),
                "org.freedesktop.DBus.Error.AccessDenied",
                "{propiedad}"
            );

            almacen
                .llamar_como(
                    DEL_SINCRONIZADOR,
                    ITEM,
                    IFACE_PROPIEDADES,
                    "Get",
                    &(IFACE_ITEM, propiedad),
                )
                .await
                .unwrap_or_else(|e| panic!("al sincronizador sí ({propiedad}): {e}"));

            almacen
                .llamar_como(
                    DE_UN_IMPOSTOR,
                    ITEM_COMUN,
                    IFACE_PROPIEDADES,
                    "Get",
                    &(IFACE_ITEM, propiedad),
                )
                .await
                .unwrap_or_else(|e| panic!("una contraseña común a cualquiera ({propiedad}): {e}"));
        }

        // `GetAll` no falla entero: zbus deja afuera las propiedades cuyo getter
        // da error. Lo que importa es que al impostor no le lleguen esas dos.
        for (emisor, las_ve) in [(DE_UN_IMPOSTOR, false), (DEL_SINCRONIZADOR, true)] {
            let respuesta = almacen
                .llamar_como(emisor, ITEM, IFACE_PROPIEDADES, "GetAll", &(IFACE_ITEM,))
                .await
                .expect("GetAll");
            let todas: HashMap<String, OwnedValue> =
                respuesta.body().deserialize().expect("GetAll");
            for propiedad in ["Attributes", "Label"] {
                assert_eq!(
                    todas.contains_key(propiedad),
                    las_ve,
                    "GetAll de {emisor}: {propiedad}"
                );
            }
        }
    }

    /// Un pedido sin emisor en la cabecera se rechaza, por el camino real.
    #[tokio::test]
    async fn sin_emisor_en_la_cabecera_no_recibe_el_secreto_por_dbus() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        let error = almacen
            .pedir_secreto(None)
            .await
            .expect_err("un pedido sin emisor no puede leer el ítem");

        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
    }

    // ── El espacio de nombres del portal (#33) ──
    //
    // El secreto maestro de una aplicación no lo toca nadie desde el bus: ni un
    // proceso cualquiera ni el sincronizador, que es el único que pasa la puerta
    // del almacén. Por eso cada caso se prueba con los dos, y por eso se mira
    // que no se le haya preguntado nada al bus: no hay a quién.
    //
    // El ítem del portal está publicado en la prueba aunque el demonio no lo
    // publique: así lo que se prueba es la segunda capa, la de cada método.
    //
    // Las escrituras rechazadas corren con la sesión **abierta**, para que una
    // puerta rota escriba de verdad y la prueba lo vea. Adónde escribiría lo
    // vigila `las_pruebas_no_apuntan_al_llavero_real`, y cada prueba lo vuelve a
    // mirar antes de empezar: una puerta rota no puede reescribir el llavero de
    // quien corre las pruebas.

    /// Los dos que llaman: el que no pasa ninguna puerta y el que pasa la del
    /// almacén de cuentas. Para el portal, los dos son nadie.
    const QUIENES: [&str; 2] = [DE_UN_IMPOSTOR, DEL_SINCRONIZADOR];

    /// Antes de una prueba que puede escribir: la base es la de las pruebas.
    fn la_base_es_la_de_las_pruebas() {
        let ruta = keyring_path().expect("en las pruebas siempre hay ruta");
        assert!(
            ruta.starts_with(std::env::temp_dir()),
            "la prueba no arranca: la base iría a {}",
            ruta.display()
        );
    }

    /// Las propiedades de un `CreateItem` con estos atributos.
    fn propiedades_con(atributos: HashMap<String, String>) -> HashMap<String, Value<'static>> {
        HashMap::from([
            (
                "org.freedesktop.Secret.Item.Label".to_string(),
                Value::from("Secreto de org.example.Cifradora"),
            ),
            (
                "org.freedesktop.Secret.Item.Attributes".to_string(),
                Value::from(atributos),
            ),
        ])
    }

    /// El secreto del ítem del portal como quedó en el demonio, sin el bus.
    async fn secreto_del_portal(almacen: &Almacen) -> Option<Vec<u8>> {
        almacen
            .estado
            .lock()
            .await
            .items
            .get(ITEM_DEL_PORTAL)
            .map(|item| item.secret.clone())
    }

    /// Cuántos ítems tiene el demonio, sin el bus.
    async fn cuantos_items(almacen: &Almacen) -> usize {
        almacen.estado.lock().await.items.len()
    }

    /// Los atributos que se parecen al esquema del portal, o que llevan la
    /// marca del demonio. Ninguno lo puede crear nadie.
    fn parecidos_al_portal() -> Vec<HashMap<String, String>> {
        let con = |clave: &str, valor: &str| {
            HashMap::from([
                (clave.to_string(), valor.to_string()),
                ("app_id".to_string(), APP_DEL_PORTAL.to_string()),
            ])
        };
        vec![
            // Lo que el demonio guarda hoy, y lo que guardaba hasta 0.7.8.
            portal_attributes(APP_DEL_PORTAL),
            legacy_portal_attributes(APP_DEL_PORTAL),
            // El valor, disfrazado.
            con("xdg:schema", "Org.Freedesktop.Portal.Secret"),
            con("xdg:schema", "ORG.FREEDESKTOP.PORTAL.SECRET"),
            con("xdg:schema", " org.freedesktop.portal.Secret "),
            con("xdg:schema", "org.freedesktop.portal.Secret\n"),
            con("xdg:schema", "org.freedesktop.portal.\u{200b}Secret"),
            con("xdg:schema", "org_freedesktop_portal_Secret"),
            // La clave, disfrazada.
            con("XDG:Schema", PORTAL_SCHEMA),
            con(" xdg:schema", PORTAL_SCHEMA),
            con("xdg_schema", PORTAL_SCHEMA),
            con("xdg:\u{feff}schema", PORTAL_SCHEMA),
            // La marca del demonio, sola y con cualquier valor.
            HashMap::from([(PORTAL_ORIGIN_ATTRIBUTE.to_string(), "otra".to_string())]),
            HashMap::from([("Vasak-Keyring:Origin".to_string(), String::new())]),
            // El esquema bueno escondido detrás de otra clave `xdg:schema`.
            HashMap::from([
                ("xdg:schema".to_string(), "com.otro.Programa".to_string()),
                ("XDG:SCHEMA".to_string(), PORTAL_SCHEMA.to_string()),
            ]),
        ]
    }

    /// La regla sola: todo lo de arriba es del portal.
    #[test]
    fn los_parecidos_al_esquema_del_portal_quedan_reservados() {
        for atributos in parecidos_al_portal() {
            assert!(
                is_portal_attributes(&atributos),
                "{atributos:?} se lee como un secreto del portal y tiene que quedar reservado"
            );
        }
    }

    /// Y lo que no: la reserva no puede tapar a las aplicaciones que guardan lo
    /// suyo con un esquema propio, ni al resto del llavero.
    #[test]
    fn lo_que_no_es_del_portal_no_queda_reservado() {
        let ajenos = [
            HashMap::new(),
            HashMap::from([("app_id".to_string(), APP_DEL_PORTAL.to_string())]),
            HashMap::from([(
                "xdg:schema".to_string(),
                "org.freedesktop.Secret.Generic".to_string(),
            )]),
            HashMap::from([(
                "xdg:schema".to_string(),
                "org.freedesktop.portal.Secret2".to_string(),
            )]),
            HashMap::from([(
                "xdg:schema".to_string(),
                "org.gnome.portal.Secret".to_string(),
            )]),
            HashMap::from([("xdg:schema".to_string(), ACCOUNTS_STORE_SCHEMA.to_string())]),
            // El nombre del esquema en otra clave no es el esquema.
            HashMap::from([("comentario".to_string(), PORTAL_SCHEMA.to_string())]),
            HashMap::from([("origin".to_string(), "portal-backend".to_string())]),
        ];
        for atributos in ajenos {
            assert!(
                !is_portal_attributes(&atributos),
                "{atributos:?} no es del portal y no puede quedar reservado"
            );
        }
    }

    /// La reserva es más ancha que la búsqueda, y tiene que seguir siéndolo:
    /// todo lo que el backend del portal puede encontrar —lo de hoy y lo de
    /// antes— queda del lado reservado. Si esto se rompe, hay un ítem que el
    /// portal le daría a una aplicación y que el bus puede crear.
    #[test]
    fn la_reserva_cubre_todo_lo_que_busca_el_portal() {
        for app in [APP_DEL_PORTAL, "", "x", "org.example.Otra"] {
            assert!(is_portal_attributes(&portal_attributes(app)), "{app}");
            assert!(
                is_portal_attributes(&legacy_portal_attributes(app)),
                "{app}"
            );
        }
    }

    #[tokio::test]
    async fn nadie_crea_un_item_con_el_esquema_del_portal() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        la_base_es_la_de_las_pruebas();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;
        let antes = cuantos_items(&almacen).await;

        for emisor in QUIENES {
            for atributos in parecidos_al_portal() {
                for replace in [false, true] {
                    let error = almacen
                        .llamar_como(
                            emisor,
                            COLECCION_DEL_LOGIN,
                            IFACE_COLECCION,
                            "CreateItem",
                            &(
                                propiedades_con(atributos.clone()),
                                secreto("elegido por quien llama"),
                                replace,
                            ),
                        )
                        .await
                        .expect_err("nadie crea un ítem con el esquema del portal");
                    assert_eq!(
                        nombre_del_error(&error),
                        "org.freedesktop.DBus.Error.AccessDenied",
                        "{emisor}, replace={replace}, {atributos:?}"
                    );
                }
            }
        }

        assert_eq!(
            cuantos_items(&almacen).await,
            antes,
            "no se creó nada: ni plantado ni reemplazado"
        );
        assert_eq!(
            secreto_del_portal(&almacen).await.as_deref(),
            Some(SECRETO_DEL_PORTAL),
            "el secreto de la aplicación sigue siendo el suyo"
        );
        assert!(
            almacen.preguntados().await.is_empty(),
            "para el portal no hay nadie autorizado, así que no hay nada que preguntarle al bus"
        );
    }

    #[tokio::test]
    async fn nadie_cambia_el_secreto_de_una_aplicacion() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        la_base_es_la_de_las_pruebas();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        for emisor in QUIENES {
            let error = almacen
                .llamar_como(
                    emisor,
                    ITEM_DEL_PORTAL,
                    IFACE_ITEM,
                    "SetSecret",
                    &(secreto("elegido por quien llama"),),
                )
                .await
                .expect_err("nadie cambia el secreto de una aplicación");
            assert_eq!(
                nombre_del_error(&error),
                "org.freedesktop.DBus.Error.AccessDenied",
                "{emisor}"
            );
        }
        assert_eq!(
            secreto_del_portal(&almacen).await.as_deref(),
            Some(SECRETO_DEL_PORTAL)
        );
        assert!(almacen.preguntados().await.is_empty());
    }

    #[tokio::test]
    async fn nadie_lee_el_secreto_de_una_aplicacion() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;
        let sesion = OwnedObjectPath::try_from(SESION).expect("la sesión de la prueba");
        let pedidos = vec![
            OwnedObjectPath::try_from(ITEM_DEL_PORTAL).expect("ruta"),
            OwnedObjectPath::try_from(ITEM_COMUN).expect("ruta"),
        ];

        for emisor in QUIENES {
            let error = almacen
                .pedir_secreto_de(ITEM_DEL_PORTAL, Some(emisor))
                .await
                .expect_err("nadie lee el secreto de una aplicación");
            assert_eq!(
                nombre_del_error(&error),
                "org.freedesktop.DBus.Error.AccessDenied",
                "GetSecret de {emisor}"
            );

            let respuesta = almacen
                .llamar_como(
                    emisor,
                    SERVICIO,
                    IFACE_SERVICIO,
                    "GetSecrets",
                    &(&pedidos, &sesion),
                )
                .await
                .expect("GetSecrets devuelve la parte que se puede leer");
            let mapa: HashMap<OwnedObjectPath, SecretStruct> =
                respuesta.body().deserialize().expect("GetSecrets");
            let rutas: Vec<&str> = mapa.keys().map(|r| r.as_str()).collect();
            assert_eq!(
                rutas,
                vec![ITEM_COMUN],
                "GetSecrets de {emisor}: la común sí, la del portal no"
            );
        }
        assert!(almacen.preguntados().await.is_empty());
    }

    #[tokio::test]
    async fn nadie_borra_el_secreto_de_una_aplicacion() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        la_base_es_la_de_las_pruebas();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        for emisor in QUIENES {
            let error = almacen
                .llamar_como(emisor, ITEM_DEL_PORTAL, IFACE_ITEM, "Delete", &())
                .await
                .expect_err("nadie borra el secreto de una aplicación");
            assert_eq!(
                nombre_del_error(&error),
                "org.freedesktop.DBus.Error.AccessDenied",
                "Item.Delete de {emisor}"
            );

            // Borrar la colección se lo llevaría con todo lo demás. Al
            // sincronizador la puerta del almacén lo deja pasar: lo que lo frena
            // es el portal.
            let error = almacen
                .llamar_como(emisor, COLECCION_DEL_LOGIN, IFACE_COLECCION, "Delete", &())
                .await
                .expect_err("nadie borra la colección que guarda el secreto de una aplicación");
            assert_eq!(
                nombre_del_error(&error),
                "org.freedesktop.DBus.Error.AccessDenied",
                "Collection.Delete de {emisor}"
            );
        }

        assert_eq!(
            secreto_del_portal(&almacen).await.as_deref(),
            Some(SECRETO_DEL_PORTAL)
        );
        assert!(
            almacen
                .estado
                .lock()
                .await
                .collections
                .contains_key(COLECCION_DEL_LOGIN),
            "la colección sigue ahí"
        );
        assert!(
            almacen.preguntados().await.is_empty(),
            "la colección se niega por el portal antes de preguntar por el almacén"
        );
    }

    #[tokio::test]
    async fn nadie_describe_el_secreto_de_una_aplicacion() {
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;
        let propiedades = ["Label", "Attributes", "Created", "Modified", "Locked"];

        for emisor in QUIENES {
            for propiedad in propiedades {
                let error = almacen
                    .llamar_como(
                        emisor,
                        ITEM_DEL_PORTAL,
                        IFACE_PROPIEDADES,
                        "Get",
                        &(IFACE_ITEM, propiedad),
                    )
                    .await
                    .expect_err("nadie describe el secreto de una aplicación");
                assert_eq!(
                    nombre_del_error(&error),
                    "org.freedesktop.DBus.Error.AccessDenied",
                    "{propiedad} de {emisor}"
                );
            }

            let respuesta = almacen
                .llamar_como(
                    emisor,
                    ITEM_DEL_PORTAL,
                    IFACE_PROPIEDADES,
                    "GetAll",
                    &(IFACE_ITEM,),
                )
                .await
                .expect("GetAll");
            let todas: HashMap<String, OwnedValue> =
                respuesta.body().deserialize().expect("GetAll");
            for propiedad in propiedades {
                assert!(
                    !todas.contains_key(propiedad),
                    "GetAll de {emisor} trajo {propiedad}"
                );
            }

            // Y cambiarle el nombre o los atributos tampoco: no hay setter.
            // Cambiar los atributos era la otra forma de meter un ítem cualquiera
            // en el espacio del portal.
            for (propiedad, valor) in [
                ("Label", Value::from("otro nombre")),
                (
                    "Attributes",
                    Value::from(HashMap::from([(
                        "xdg:schema".to_string(),
                        "otro".to_string(),
                    )])),
                ),
            ] {
                for ruta in [ITEM_DEL_PORTAL, ITEM_COMUN] {
                    almacen
                        .llamar_como(
                            emisor,
                            ruta,
                            IFACE_PROPIEDADES,
                            "Set",
                            &(IFACE_ITEM, propiedad, &valor),
                        )
                        .await
                        .expect_err("las propiedades de un ítem no se escriben");
                }
            }
        }
        let estado = almacen.estado.lock().await;
        let del_portal = estado.items.get(ITEM_DEL_PORTAL).expect("sigue ahí");
        assert_eq!(del_portal.attributes, portal_attributes(APP_DEL_PORTAL));
        assert!(
            estado
                .items
                .get(ITEM_COMUN)
                .is_some_and(|item| !is_portal_item(item)),
            "ninguno pasó a ser del portal"
        );
    }

    #[tokio::test]
    async fn los_secretos_del_portal_no_aparecen_en_ningun_listado() {
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;
        let busquedas = [
            HashMap::new(),
            portal_attributes(APP_DEL_PORTAL),
            HashMap::from([("app_id".to_string(), APP_DEL_PORTAL.to_string())]),
            HashMap::from([("xdg:schema".to_string(), PORTAL_SCHEMA.to_string())]),
        ];

        for emisor in QUIENES {
            for buscados in &busquedas {
                let respuesta = almacen
                    .llamar_como(
                        emisor,
                        COLECCION_DEL_LOGIN,
                        IFACE_COLECCION,
                        "SearchItems",
                        &(buscados,),
                    )
                    .await
                    .expect("Collection.SearchItems");
                let rutas: Vec<OwnedObjectPath> = respuesta.body().deserialize().expect("rutas");
                assert!(
                    !rutas.iter().any(|r| r.as_str() == ITEM_DEL_PORTAL),
                    "Collection.SearchItems de {emisor} con {buscados:?}: {rutas:?}"
                );

                let respuesta = almacen
                    .llamar_como(
                        emisor,
                        SERVICIO,
                        IFACE_SERVICIO,
                        "SearchItems",
                        &(buscados,),
                    )
                    .await
                    .expect("Service.SearchItems");
                let (abiertos, cerrados): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) =
                    respuesta.body().deserialize().expect("rutas");
                assert!(
                    !abiertos
                        .iter()
                        .chain(cerrados.iter())
                        .any(|r| r.as_str() == ITEM_DEL_PORTAL),
                    "Service.SearchItems de {emisor} con {buscados:?}"
                );
            }

            let respuesta = almacen
                .llamar_como(
                    emisor,
                    COLECCION_DEL_LOGIN,
                    IFACE_PROPIEDADES,
                    "Get",
                    &(IFACE_COLECCION, "Items"),
                )
                .await
                .expect("Items de la colección");
            let valor: OwnedValue = respuesta.body().deserialize().expect("Items");
            let rutas: Vec<OwnedObjectPath> =
                valor.try_into().expect("Items es una lista de rutas");
            let rutas: Vec<&str> = rutas.iter().map(|r| r.as_str()).collect();
            assert!(rutas.contains(&ITEM_COMUN), "{emisor}: {rutas:?}");
            assert!(
                !rutas.contains(&ITEM_DEL_PORTAL),
                "Items de {emisor}: {rutas:?}"
            );
        }
    }

    /// Los caminos que publican ítems —el arranque y el desbloqueo— pasan por
    /// `published_paths`, y ésa deja afuera los del portal.
    #[test]
    fn los_secretos_del_portal_no_se_publican_al_cargar() {
        let mut state = KeyringState::new();
        state.items.insert(
            "/c/items/0".into(),
            ItemInfo {
                attributes: portal_attributes(APP_DEL_PORTAL),
                ..entrada(b"del portal")
            },
        );
        state.items.insert(
            "/c/items/1".into(),
            ItemInfo {
                attributes: legacy_portal_attributes(APP_DEL_PORTAL),
                ..entrada(b"del portal, de antes")
            },
        );
        state
            .items
            .insert("/c/items/2".into(), entrada(b"la del navegador"));
        state
            .items
            .insert("/c/items/3".into(), entrada_protegida(b"la del almacen"));
        let rutas: Vec<String> = (0..4).map(|n| format!("/c/items/{n}")).collect();

        assert_eq!(
            published_paths(&state, &rutas),
            vec!["/c/items/2".to_string(), "/c/items/3".to_string()]
        );
    }

    /// Lo que no puede romperse: el portal le sigue dando a cada aplicación su
    /// secreto, estable, y el que crea queda en la base y fuera del bus.
    #[tokio::test]
    async fn el_portal_sigue_dando_el_secreto_de_cada_aplicacion() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let _escritura = EscrituraComoEstaba::nuevo();
        unblock_writes();
        la_base_es_la_de_las_pruebas();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        let el_que_tenia = app_master_secret(&almacen.estado, APP_DEL_PORTAL)
            .await
            .expect("el portal da el secreto que la aplicación ya tenía");
        assert_eq!(el_que_tenia, SECRETO_DEL_PORTAL);

        let nueva = "org.example.Nueva";
        let primero = app_master_secret(&almacen.estado, nueva)
            .await
            .expect("el portal crea el secreto de una aplicación nueva");
        assert_eq!(primero.len(), PORTAL_SECRET_LEN);
        let segundo = app_master_secret(&almacen.estado, nueva)
            .await
            .expect("y lo vuelve a dar");
        assert_eq!(primero, segundo, "el secreto es estable");

        let ruta = {
            let estado = almacen.estado.lock().await;
            let (ruta, item) = estado
                .items
                .iter()
                .find(|(_, item)| item.attributes == portal_attributes(nueva))
                .expect("el secreto nuevo está en memoria, con la marca del demonio");
            assert_eq!(item.secret, primero);
            assert!(
                estado
                    .collections
                    .get(COLECCION_DEL_LOGIN)
                    .is_some_and(|c| c.items.contains(ruta)),
                "va en la colección del login"
            );
            ruta.clone()
        };
        assert!(
            almacen
                .demonio
                .object_server()
                .interface::<_, ItemInterface>(ruta.as_str())
                .await
                .is_err(),
            "el secreto nuevo no se publica en el bus"
        );

        // Y quedó en la base —la de las pruebas—, con la marca: sin ella, el
        // próximo arranque lo tomaría por uno de antes y lo cambiaría.
        // Con la contraseña que tiene la sesión, la misma con la que guardó.
        let clave = master_password().expect("la sesión de la prueba está abierta");
        let guardado = crypto::decrypt_database(
            &std::fs::read(keyring_path().expect("ruta")).expect("la base de las pruebas"),
            &clave,
        )
        .expect("la base se abre con la contraseña de la sesión");
        assert!(guardado
            .items
            .iter()
            .any(|si| si.attributes == portal_attributes(nueva) && si.secret == primero));
        assert_eq!(
            guardado.format, PORTAL_NAMESPACE_FORMAT,
            "la base se guarda con el formato nuevo: si no, el próximo arranque le quitaría la marca"
        );
    }

    /// La marca de origen vale sólo en una base que escribió un demonio que no
    /// deja crearla desde el bus. En una de antes la pudo haber puesto
    /// cualquiera —la marca no estaba reservada—, así que se quita al cargar.
    #[test]
    fn la_marca_de_origen_de_una_base_de_antes_no_vale() {
        let marcado = portal_attributes(APP_DEL_PORTAL);
        let disfrazado = HashMap::from([
            ("xdg:schema".to_string(), PORTAL_SCHEMA.to_string()),
            ("app_id".to_string(), APP_DEL_PORTAL.to_string()),
            (
                "Vasak-Keyring:Origin".to_string(),
                PORTAL_ORIGIN_VALUE.to_string(),
            ),
        ]);

        for atributos in [&marcado, &disfrazado] {
            let de_antes = trusted_attributes(atributos, 0);
            assert_eq!(
                de_antes,
                legacy_portal_attributes(APP_DEL_PORTAL),
                "en una base de antes la marca se quita, y lo demás queda: {atributos:?}"
            );
            assert!(
                is_portal_item(&ItemInfo {
                    attributes: de_antes,
                    ..entrada(b"x")
                }),
                "sin la marca sigue siendo del portal, y sigue fuera del bus"
            );
        }
        assert_eq!(
            trusted_attributes(&marcado, PORTAL_NAMESPACE_FORMAT),
            marcado,
            "en una base nueva la marca vale"
        );
        let comun = HashMap::from([("url".to_string(), "https://ejemplo".to_string())]);
        assert_eq!(trusted_attributes(&comun, 0), comun);
    }

    /// Una base con este secreto, escrita con el formato que se diga.
    async fn base_con_un_secreto_del_portal(
        ruta: &std::path::Path,
        password: &str,
        format: u32,
        secreto: &[u8],
    ) {
        let db = crypto::KeyringDatabase {
            format,
            items: vec![crypto::SecretItem {
                label: format!("Secreto de {APP_DEL_PORTAL}"),
                attributes: portal_attributes(APP_DEL_PORTAL),
                secret: secreto.to_vec(),
            }],
        };
        let datos = crypto::encrypt_database(&db, password).expect("no se pudo cifrar la base");
        tokio::fs::write(ruta, datos)
            .await
            .expect("no se pudo escribir la base");
    }

    /// El caso que la marca sola no cubría: antes de esta versión alguien
    /// planta el secreto de una aplicación **con la marca puesta**. Al cargar
    /// esa base, por el arranque o por el desbloqueo, la marca se cae y el
    /// portal no se lo da a la aplicación. En una base nueva, el mismo ítem sí.
    #[tokio::test]
    async fn un_secreto_plantado_con_la_marca_antes_de_esta_version_no_se_entrega() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let _escritura = EscrituraComoEstaba::nuevo();
        la_base_es_la_de_las_pruebas();
        let dir = DirDePrueba::nuevo("portal-de-antes");
        let ruta = dir.ruta().join("keyring.db");
        let plantado = b"una clave con la marca, elegida por otro";
        let clave = master_password().expect("la sesión de la prueba está abierta");

        for (format, se_entrega) in [(0, false), (PORTAL_NAMESPACE_FORMAT, true)] {
            base_con_un_secreto_del_portal(&ruta, &clave, format, plantado).await;

            // Por el arranque.
            let carga = items_from_disk(&ruta, Some(&clave))
                .await
                .expect("la base se lee");
            assert_eq!(carga.items.len(), 1);
            assert_eq!(
                carga.items[0].attributes == portal_attributes(APP_DEL_PORTAL),
                se_entrega,
                "arranque, formato {format}: {:?}",
                carga.items[0].attributes
            );

            // Por el desbloqueo, que es el que carga la base de la sesión.
            let db =
                crypto::decrypt_database(&tokio::fs::read(&ruta).await.expect("la base"), &clave)
                    .expect("la base se abre");
            let estado = Arc::new(Mutex::new(KeyringState::new()));
            reload_collection(&estado, COLECCION_DEL_LOGIN, &db).await;

            let recibido = app_master_secret(&estado, APP_DEL_PORTAL)
                .await
                .expect("la aplicación recibe un secreto");
            assert_eq!(
                recibido == plantado,
                se_entrega,
                "desbloqueo, formato {format}: la marca de una base de antes no vale"
            );
        }
    }

    /// Un secreto de antes de esta versión —sin la marca— pudo haberlo plantado
    /// cualquiera, y no se le da a la aplicación: recibe uno nuevo. El de antes
    /// queda donde estaba, sin usarse ni borrarse.
    #[tokio::test]
    async fn un_secreto_de_antes_de_esta_version_no_se_le_da_a_la_aplicacion() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let _escritura = EscrituraComoEstaba::nuevo();
        unblock_writes();
        la_base_es_la_de_las_pruebas();
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;
        let vieja = "org.example.Vieja";
        let plantado = b"una clave que eligio otro proceso".to_vec();
        let ruta_vieja = "/org/freedesktop/secrets/collection/login/items/90";
        {
            let mut estado = almacen.estado.lock().await;
            estado.items.insert(
                ruta_vieja.to_string(),
                ItemInfo {
                    label: format!("Secreto de {vieja}"),
                    attributes: legacy_portal_attributes(vieja),
                    secret: plantado.clone(),
                    content_type: "text/plain".into(),
                    created: 1700,
                    modified: 1700,
                },
            );
        }

        let recibido = app_master_secret(&almacen.estado, vieja)
            .await
            .expect("la aplicación recibe un secreto");
        assert_ne!(
            recibido, plantado,
            "el secreto de antes pudo haberlo plantado cualquiera: no se entrega"
        );
        assert_eq!(recibido.len(), PORTAL_SECRET_LEN);
        assert_eq!(
            app_master_secret(&almacen.estado, vieja).await.as_ref(),
            Ok(&recibido),
            "y el nuevo es el que queda"
        );
        assert_eq!(
            almacen
                .estado
                .lock()
                .await
                .items
                .get(ruta_vieja)
                .map(|item| item.secret.clone()),
            Some(plantado),
            "el de antes no se toca"
        );
    }

    // ── El llavero entero, del otro lado de una conexión punto a punto ──────
    //
    // Sin `dbus-daemon`: dos puntas de un `UnixStream::pair()`, una con el
    // demonio y la otra con el cliente. Lo que se prueba es el servicio de
    // verdad, con los mismos mensajes que viajan por el bus de sesión —el
    // nombre del error y la señal, no una función de Rust que los devuelve.
    //
    // El estado se arma a mano y no con `register_default_collection`, que lee
    // la base del disco: una prueba no puede escribir en el llavero real de
    // quien la corre.

    const SERVICIO: &str = "/org/freedesktop/secrets";
    const IFACE_SERVICIO: &str = "org.freedesktop.Secret.Service";
    const IFACE_COLECCION: &str = "org.freedesktop.Secret.Collection";
    const IFACE_ITEM: &str = "org.freedesktop.Secret.Item";
    const IFACE_PROPIEDADES: &str = "org.freedesktop.DBus.Properties";
    const ITEM: &str = "/org/freedesktop/secrets/collection/login/items/0";
    /// El ítem de la colección que no depende del control de acceso, en el
    /// llavero de la prueba protegida.
    const ITEM_COMUN: &str = "/org/freedesktop/secrets/collection/login/items/1";
    /// El secreto maestro de una aplicación, del backend del portal.
    const ITEM_DEL_PORTAL: &str = "/org/freedesktop/secrets/collection/login/items/2";
    const APP_DEL_PORTAL: &str = "org.example.Cifradora";
    const SECRETO_DEL_PORTAL: &[u8] = b"el secreto maestro de la aplicacion";
    const SESION: &str = "/org/freedesktop/secrets/session/s0";
    const ESPERA: std::time::Duration = std::time::Duration::from_secs(5);

    /// El llavero de la prueba: el demonio de un lado, el cliente del otro, y
    /// el estado con una colección abierta, un ítem y una sesión `plain`.
    ///
    /// Las dos conexiones se devuelven y se quedan vivas en la prueba: si se
    /// suelta la del demonio, el bus de la otra punta se corta y los avisos no
    /// llegan.
    async fn llavero() -> (zbus::Connection, zbus::Connection) {
        let state = Arc::new(Mutex::new(KeyringState::new()));
        {
            let mut s = state.lock().await;
            s.collections.insert(
                COLECCION_DEL_LOGIN.to_string(),
                CollectionInfo {
                    label: "Default collection".into(),
                    locked: false,
                    items: vec![ITEM.to_string()],
                    created: 1700,
                    modified: 1700,
                },
            );
            s.aliases
                .insert("default".into(), COLECCION_DEL_LOGIN.to_string());
            s.items.insert(
                ITEM.to_string(),
                ItemInfo {
                    label: "el de la prueba".into(),
                    attributes: HashMap::new(),
                    secret: b"el secreto".to_vec(),
                    content_type: "text/plain".into(),
                    created: 1700,
                    modified: 1700,
                },
            );
            s.sessions.insert(
                SESION.to_string(),
                SessionInfo {
                    algorithm: "plain".into(),
                    shared_key: None,
                    created: 1700,
                },
            );
        }

        let (extremo_del_demonio, extremo_del_cliente) = tokio::net::UnixStream::pair().unwrap();
        let demonio = zbus::connection::Builder::unix_stream(extremo_del_demonio)
            .server(zbus::Guid::generate())
            .unwrap()
            .p2p()
            .build();
        let cliente = zbus::connection::Builder::unix_stream(extremo_del_cliente)
            .p2p()
            .build();
        let (demonio, cliente) = tokio::join!(demonio, cliente);
        let demonio = demonio.expect("no se pudo levantar el bus de la prueba");
        let cliente = cliente.expect("no se pudo levantar el cliente de la prueba");

        demonio
            .object_server()
            .at(
                SERVICIO,
                ServiceInterface::new(demonio.clone(), Arc::clone(&state)),
            )
            .await
            .expect("no se pudo publicar el servicio");
        demonio
            .object_server()
            .at(
                COLECCION_DEL_LOGIN,
                CollectionInterface {
                    state: Arc::clone(&state),
                    conn: demonio.clone(),
                    path: COLECCION_DEL_LOGIN.to_string(),
                    alias: "login".into(),
                },
            )
            .await
            .expect("no se pudo publicar la colección");
        demonio
            .object_server()
            .at(
                ITEM,
                ItemInterface {
                    state: Arc::clone(&state),
                    conn: demonio.clone(),
                    path: ITEM.to_string(),
                },
            )
            .await
            .expect("no se pudo publicar el ítem");

        (demonio, cliente)
    }

    /// El mismo llavero de la prueba, con el ítem marcado como protegido.
    ///
    /// Va aparte de `llavero()` en vez de darle un parámetro: el caso normal y el
    /// protegido se leen distinto de un vistazo, y un `llavero(true)` esconde
    /// justo el dato que cada prueba viene a mirar. La segunda entrada es la que
    /// no depende de este control, y está para comprobar que el filtro es por
    /// ítem y no una negación general —si el control tapara el servicio entero,
    /// las contraseñas de los navegadores se dejarían de guardar y ni una prueba
    /// que mire sólo el ítem protegido lo notaría—.
    ///
    /// El bus falso se publica aparte, con [`llavero_con_item_protegido_y_bus`], y
    /// no con un parámetro acá: la puerta del almacén **siempre** pregunta al bus,
    /// así que un llavero sin bus detrás sólo sirve para las pruebas que no la
    /// usan, y para ésas se lee mejor que el bus no esté.
    async fn llavero_con_item_protegido() -> (zbus::Connection, zbus::Connection) {
        let (demonio, cliente, _) =
            construir_llavero_con_item_protegido(ACCOUNTS_SYNC_EXECUTABLE).await;
        (demonio, cliente)
    }

    /// El mismo llavero, y además un bus falso del otro lado del cliente.
    ///
    /// Hace falta porque la puerta del almacén **siempre** le pregunta al bus quién
    /// tiene `ar.net.vasak.os.AccountsSync`, y sobre una conexión punto a punto no
    /// hay bus al que preguntarle: las dos puntas se ven y nada más. Sin el bus
    /// falso, `GetSecret` sobre el ítem protegido cortaría en la pregunta, que es
    /// un caso de rechazo pero no el que se quiere comprobar.
    ///
    /// Lo que devuelve de más es el registro de los nombres preguntados, porque
    /// hay que poder afirmar que se preguntó **por el nombre del sincronizador** y
    /// no por otro, y eso no se ve en el resultado de la llamada.
    async fn llavero_con_item_protegido_y_bus(
        bus: Option<BusFalso>,
        esperado: &str,
    ) -> (
        zbus::Connection,
        zbus::Connection,
        Arc<Mutex<Vec<String>>>,
        Arc<Mutex<KeyringState>>,
    ) {
        let (demonio, cliente, estado) = construir_llavero_con_item_protegido(esperado).await;

        let preguntados = match bus {
            Some(bus) => {
                let preguntados = bus.registro();
                test_bus::publicar(&cliente, bus).await;
                // Recién construida la conexión, el primer mensaje se pierde. La
                // puerta pregunta por el nombre antes que nada, y sin el viaje de
                // calentamiento esa pregunta sería la que se pierde: la prueba
                // rechazaría por un motivo de `p2p` y no por el que quiere ver.
                test_bus::calentar(&demonio).await;
                preguntados
            }
            None => Arc::new(Mutex::new(Vec::new())),
        };

        (demonio, cliente, preguntados, estado)
    }

    /// El estado del llavero, y nada del bus.
    ///
    /// Aparte porque es lo único que tienen en común [`llavero`] y las dos
    /// variantes del llavero protegido: el que arma el estado no tiene por qué
    /// saber si quien va a preguntar es el demonio, el cliente o un bus falso.
    async fn construir_llavero_con_item_protegido(
        esperado: &str,
    ) -> (zbus::Connection, zbus::Connection, Arc<Mutex<KeyringState>>) {
        let state = Arc::new(Mutex::new(KeyringState::new()));
        {
            let mut s = state.lock().await;
            s.executable_overrides
                .insert(ACCOUNTS_SYNC_EXECUTABLE, esperado.to_owned());
            // Las tres rutas de abajo ya están tomadas: un ítem nuevo —el que
            // crea el portal en una prueba— no puede pisar ninguna.
            s.next_item = 3;
            s.collections.insert(
                COLECCION_DEL_LOGIN.to_string(),
                CollectionInfo {
                    label: "Default collection".into(),
                    locked: false,
                    items: vec![
                        ITEM.to_string(),
                        ITEM_COMUN.to_string(),
                        ITEM_DEL_PORTAL.to_string(),
                    ],
                    created: 1700,
                    modified: 1700,
                },
            );
            s.aliases
                .insert("default".into(), COLECCION_DEL_LOGIN.to_string());
            s.items.insert(
                ITEM.to_string(),
                ItemInfo {
                    label: "la clave del almacen".into(),
                    attributes: HashMap::from([(
                        ATRIBUTO_ESQUEMA.to_string(),
                        ACCOUNTS_STORE_SCHEMA.to_string(),
                    )]),
                    secret: b"la clave del almacen".to_vec(),
                    content_type: "text/plain".into(),
                    created: 1700,
                    modified: 1700,
                },
            );
            s.items.insert(
                ITEM_COMUN.to_string(),
                ItemInfo {
                    label: "la del navegador".into(),
                    attributes: HashMap::new(),
                    secret: b"la contrasena del navegador".to_vec(),
                    content_type: "text/plain".into(),
                    created: 1700,
                    modified: 1700,
                },
            );
            // El secreto de una aplicación, como lo deja el backend del portal.
            s.items.insert(
                ITEM_DEL_PORTAL.to_string(),
                ItemInfo {
                    label: format!("Secreto de {APP_DEL_PORTAL}"),
                    attributes: portal_attributes(APP_DEL_PORTAL),
                    secret: SECRETO_DEL_PORTAL.to_vec(),
                    content_type: "application/octet-stream".into(),
                    created: 1700,
                    modified: 1700,
                },
            );
            s.sessions.insert(
                SESION.to_string(),
                SessionInfo {
                    algorithm: "plain".into(),
                    shared_key: None,
                    created: 1700,
                },
            );
        }

        let (extremo_del_demonio, extremo_del_cliente) = tokio::net::UnixStream::pair().unwrap();
        let demonio = zbus::connection::Builder::unix_stream(extremo_del_demonio)
            .server(zbus::Guid::generate())
            .unwrap()
            .p2p()
            .build();
        let cliente = zbus::connection::Builder::unix_stream(extremo_del_cliente)
            .p2p()
            .build();
        let (demonio, cliente) = tokio::join!(demonio, cliente);
        let demonio = demonio.expect("no se pudo levantar el bus de la prueba");
        let cliente = cliente.expect("no se pudo levantar el cliente de la prueba");

        demonio
            .object_server()
            .at(
                SERVICIO,
                ServiceInterface::new(demonio.clone(), Arc::clone(&state)),
            )
            .await
            .expect("no se pudo publicar el servicio");
        demonio
            .object_server()
            .at(
                COLECCION_DEL_LOGIN,
                CollectionInterface {
                    state: Arc::clone(&state),
                    conn: demonio.clone(),
                    path: COLECCION_DEL_LOGIN.to_string(),
                    alias: "default".to_string(),
                },
            )
            .await
            .expect("no se pudo publicar la colección");
        // El del portal también se publica, aunque el demonio no lo haga: así
        // se prueba la segunda capa, la de cada método, por si algún camino
        // futuro llegara a publicarlo.
        for ruta in [ITEM, ITEM_COMUN, ITEM_DEL_PORTAL] {
            demonio
                .object_server()
                .at(
                    ruta,
                    ItemInterface {
                        state: Arc::clone(&state),
                        conn: demonio.clone(),
                        path: ruta.to_string(),
                    },
                )
                .await
                .expect("no se pudo publicar el ítem");
        }

        (demonio, cliente, state)
    }

    /// Una llamada al demonio por nombre de método.
    ///
    /// Sin destino, que en una conexión punto a punto es la otra punta: es lo
    /// único que hay. Devuelve el mensaje entero, para que cada prueba mire la
    /// parte que le importa —el cuerpo, o el nombre del error— y no una
    /// función de Rust que la traduzca.
    async fn llamar<B>(
        cliente: &zbus::Connection,
        ruta: &str,
        iface: &str,
        metodo: &str,
        cuerpo: &B,
    ) -> zbus::Result<zbus::Message>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
    {
        cliente
            .call_method(
                None::<&str>,
                ruta.to_string(),
                Some(iface.to_string()),
                metodo.to_string(),
                cuerpo,
            )
            .await
    }

    /// El nombre del error con el que contestó el demonio.
    fn nombre_del_error(e: &zbus::Error) -> String {
        match e {
            zbus::Error::MethodError(nombre, _, _) => nombre.to_string(),
            otro => panic!("se esperaba un error de método del demonio y llegó {otro:?}"),
        }
    }

    /// `Service.Lock` sobre la colección del login.
    async fn bloquear(cliente: &zbus::Connection) -> Vec<OwnedObjectPath> {
        let respuesta = llamar(
            cliente,
            SERVICIO,
            IFACE_SERVICIO,
            "Lock",
            &(vec![OwnedObjectPath::try_from(COLECCION_DEL_LOGIN).unwrap()],),
        )
        .await
        .expect("bloquear una colección abierta no puede fallar");
        let (bloqueadas, dialogo): (Vec<OwnedObjectPath>, OwnedObjectPath) = respuesta
            .body()
            .deserialize()
            .expect("la respuesta de `Lock` no se entiende");
        assert_eq!(
            dialogo.as_str(),
            "/",
            "bloquear no puede abrir un diálogo de desbloqueo"
        );
        bloqueadas
    }

    /// Los `PropertiesChanged` de una ruta, en el orden en que llegan.
    async fn cambios_de(cliente: &zbus::Connection, ruta: &'static str) -> zbus::MessageStream {
        let regla = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .path(ruta)
            .and_then(|r| r.interface(IFACE_PROPIEDADES))
            .and_then(|r| r.member("PropertiesChanged"))
            .expect("no se pudo armar el filtro")
            .build();
        zbus::MessageStream::for_match_rule(regla, cliente, None)
            .await
            .expect("no se pudo escuchar la ruta")
    }

    /// El primer aviso que habla de `Locked`, o `None` si la espera se venció.
    ///
    /// `None` es exactamente lo que devuelve un `lock()` que no avisa: por eso
    /// el mensaje del fallo tiene que decir que no llegó nada, y no inventar un
    /// motivo.
    async fn primer_aviso(cambios: &mut zbus::MessageStream) -> Option<Option<bool>> {
        use futures_util::StreamExt;
        let mensaje = match tokio::time::timeout(ESPERA, cambios.next()).await {
            Ok(Some(Ok(mensaje))) => mensaje,
            _ => return None,
        };
        let (iface, cambiadas, _): (String, HashMap<String, OwnedValue>, Vec<String>) = mensaje
            .body()
            .deserialize()
            .expect("un `PropertiesChanged` que no se entiende");
        if iface != IFACE_COLECCION && iface != IFACE_ITEM {
            return None;
        }
        Some(
            cambiadas
                .get("Locked")
                .cloned()
                .and_then(|v| bool::try_from(v).ok()),
        )
    }

    /// Deja la contraseña maestra de la sesión como la quiere la prueba, y
    /// vuelve a dejarla como estaba.
    ///
    /// Sin esto ninguna prueba puede confiar en el estado: `master_password()` es
    /// del proceso entero, y las pruebas de escritura de la base —que llaman a
    /// `adopt_password`— **dejan una contraseña puesta** para la que corra
    /// después. Una prueba que necesita «sin contraseña en memoria» y no lo
    /// impone se entera tarde, y de la peor manera: con la contraseña puesta,
    /// `CreateItem` no se rechaza y guarda de verdad.
    ///
    /// La prueba toma [`estado_de_la_sesion`] mientras dura, que es lo que
    /// serializa esto con las otras que tocan el mismo estado.
    struct Sesion(Option<Zeroizing<String>>);

    impl Drop for Sesion {
        fn drop(&mut self) {
            if let Ok(mut guard) = master_store().lock() {
                *guard = self.0.take();
            }
        }
    }

    /// Sin `effectively_locked` da `true` siempre, y no se puede probar ni que el
    /// bloqueo *cambie* algo ni que un método que no lee un secreto siga
    /// contestando.
    fn sesion_abierta() -> Sesion {
        sesion(Some("la-de-la-prueba"))
    }

    /// Una sesión nueva, o una que se reinició: la contraseña todavía no llegó.
    fn sesion_cerrada() -> Sesion {
        sesion(None)
    }

    fn sesion(clave: Option<&str>) -> Sesion {
        let antes = master_store().lock().ok().and_then(|g| g.clone());
        if let Some(clave) = clave {
            set_master_password(clave);
        } else if let Ok(mut guard) = master_store().lock() {
            *guard = None;
        }
        Sesion(antes)
    }

    /// Deja el bloqueo de escritura como estaba, y lo vuelve a dejar al
    /// terminar.
    ///
    /// El estado es del proceso entero: una prueba que se lo deja puesto hace
    /// fallar a la que corra después —que es la que comprueba que un arranque
    /// sin contraseña no le bloquea el llavero a nadie—.
    struct EscrituraComoEstaba(Option<String>);

    impl EscrituraComoEstaba {
        fn nuevo() -> Self {
            Self(writes_blocked())
        }
    }

    impl Drop for EscrituraComoEstaba {
        fn drop(&mut self) {
            if let Ok(mut bloqueo) = write_block().lock() {
                *bloqueo = self.0.take();
            }
        }
    }

    /// El aviso que el sincronizador de `vasak-accounts` espera al bloquear, y
    /// que hoy no llega: sin él, la clave de una base cifrada sigue en memoria
    /// hasta la próxima revisión del servicio, que es cada **300 segundos**.
    ///
    /// Sin el fix, `Service.Lock` cambia la bandera y sale sin emitir nada, así
    /// que la espera se vence y el mensaje del fallo dice que el aviso no llegó.
    #[tokio::test]
    async fn bloquear_avisa_que_cambio_locked() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let (demonio, cliente) = llavero().await;

        let mut de_la_coleccion = cambios_de(&cliente, COLECCION_DEL_LOGIN).await;
        let mut del_item = cambios_de(&cliente, ITEM).await;

        assert_eq!(
            bloquear(&cliente).await,
            vec![OwnedObjectPath::try_from(COLECCION_DEL_LOGIN).unwrap()],
            "la colección bloqueada es la que se devuelve"
        );

        assert_eq!(
            primer_aviso(&mut de_la_coleccion).await,
            Some(Some(true)),
            "bloquear tiene que avisar en la colección que cambió `Locked`, y a `true`: el aviso \
             no llegó"
        );
        assert_eq!(
            primer_aviso(&mut del_item).await,
            Some(Some(true)),
            "y en el ítem, que es donde cada aplicación mira su propio `Locked`: el aviso no llegó"
        );

        // La propiedad releída dice lo mismo que el aviso: por eso el aviso
        // alcanza con «puede haber cambiado» y el cliente tiene que leerla.
        let respuesta = llamar(
            &cliente,
            COLECCION_DEL_LOGIN,
            IFACE_PROPIEDADES,
            "Get",
            &(IFACE_COLECCION, "Locked"),
        )
        .await
        .expect("la propiedad tiene que contestar");
        let valor: OwnedValue = respuesta
            .body()
            .deserialize()
            .expect("respuesta del demonio");
        assert_eq!(
            bool::try_from(valor).ok(),
            Some(true),
            "la propiedad y el aviso tienen que decir lo mismo"
        );
        drop(demonio);
    }

    /// El otro sentido también avisa. `Service.Unlock` es el camino por el que un
    /// cliente levanta el bloqueo de una colección, y si no dijera nada, el que
    /// oyó «se bloqueó» se quedaría creyendo que el llavero sigue bloqueado
    /// después del desbloqueo: el aviso de un sentido sin el del otro es peor que
    /// no avisar.
    ///
    /// Sin el fix, `Unlock` levanta la bandera y sale en silencio, así que la
    /// espera se vence.
    #[tokio::test]
    async fn desbloquear_tambien_avisa_que_cambio_locked() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let (demonio, cliente) = llavero().await;

        let mut de_la_coleccion = cambios_de(&cliente, COLECCION_DEL_LOGIN).await;
        let mut del_item = cambios_de(&cliente, ITEM).await;

        let _ = bloquear(&cliente).await;
        assert_eq!(
            primer_aviso(&mut de_la_coleccion).await,
            Some(Some(true)),
            "el aviso del bloqueo es el que prepara la prueba"
        );
        let _ = primer_aviso(&mut del_item).await;

        // Y ahora el desbloqueo, que también tiene que avisar.
        let respuesta = llamar(
            &cliente,
            SERVICIO,
            IFACE_SERVICIO,
            "Unlock",
            &(vec![OwnedObjectPath::try_from(COLECCION_DEL_LOGIN).unwrap()],),
        )
        .await
        .expect("desbloquear una colección con la contraseña en memoria no puede fallar");
        let (desbloqueadas, dialogo): (Vec<OwnedObjectPath>, OwnedObjectPath) = respuesta
            .body()
            .deserialize()
            .expect("la respuesta de `Unlock` no se entiende");
        assert_eq!(dialogo.as_str(), "/", "desbloquear no abre ningún diálogo");
        assert_eq!(
            desbloqueadas.len(),
            1,
            "la colección del login se desbloqueó"
        );

        assert_eq!(
            primer_aviso(&mut de_la_coleccion).await,
            Some(Some(false)),
            "desbloquear también tiene que avisar, y a `false`: el aviso no llegó"
        );
        assert_eq!(
            primer_aviso(&mut del_item).await,
            Some(Some(false)),
            "y en el ítem, que es donde cada aplicación mira su propio `Locked`: el aviso no llegó"
        );
        drop(demonio);
    }

    /// Leer un secreto con el llavero bloqueado se avisa con el nombre del
    /// estándar, `org.freedesktop.Secret.Error.IsLocked`, y no con un `Failed` y
    /// un texto: es lo que le dice al cliente que tiene que desbloquear y
    /// reintentar.
    ///
    /// La misma llamada con la colección abierta tiene que servir el secreto, o
    /// el error no probaría que lo causa el bloqueo.
    #[tokio::test]
    async fn leer_un_secreto_con_el_llavero_bloqueado_responde_is_locked() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let (demonio, cliente) = llavero().await;
        let sesion = OwnedObjectPath::try_from(SESION).unwrap();

        // Abierta: el secreto sale.
        let respuesta = llamar(&cliente, ITEM, IFACE_ITEM, "GetSecret", &(&sesion,))
            .await
            .expect("con el llavero abierto el secreto se lee");
        let (secreto,): (SecretStruct,) = respuesta.body().deserialize().expect("respuesta");
        assert_eq!(secreto.value, b"el secreto");

        // Bloqueada: el mismo camino, y ahora el nombre del estándar.
        let _ = bloquear(&cliente).await;
        let error = llamar(&cliente, ITEM, IFACE_ITEM, "GetSecret", &(&sesion,))
            .await
            .expect_err("con la colección bloqueada el secreto no puede salir");
        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.Secret.Error.IsLocked",
            "leer un secreto bloqueado se avisa con el nombre del estándar, no con el texto de un \
             `Failed` que el cliente tiene que adivinar"
        );
        drop(demonio);
    }

    /// Guardar con el llavero bloqueado también lleva el nombre del estándar, y
    /// por el motivo que dejó de lado al consumidor: el que guarda tiene que
    /// poder separar «desbloqueá y volvé a intentar» de «falló», sin leer el
    /// texto.
    ///
    /// El caso es **sin contraseña maestra en memoria**, que es como arranca una
    /// sesión nueva y como queda una que se reinició. Con la contraseña puesta
    /// y la colección marcada con `Service.Lock` la escritura sigue: ese
    /// bloqueo es por colección y no toca la base, que es justo lo que
    /// `ensure_unlocked` decide —y lo que `vasak-keyring#24` va a revisar.
    #[tokio::test]
    async fn guardar_con_el_llavero_bloqueado_responde_is_locked() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _cerrada = sesion_cerrada();
        let (demonio, cliente) = llavero().await;

        let error = llamar(
            &cliente,
            COLECCION_DEL_LOGIN,
            IFACE_COLECCION,
            "CreateItem",
            &(
                HashMap::from([(
                    "org.freedesktop.Secret.Item.Label".to_string(),
                    Value::from("el nuevo"),
                )]),
                SecretStruct {
                    session: OwnedObjectPath::try_from(SESION).unwrap(),
                    parameters: Vec::new(),
                    value: "0".repeat(64).into_bytes(),
                    content_type: "text/plain".into(),
                },
                true,
            ),
        )
        .await
        .expect_err("con el llavero bloqueado no se puede guardar");
        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.Secret.Error.IsLocked",
            "guardar con el llavero bloqueado se avisa con el nombre del estándar"
        );
        drop(demonio);
    }

    /// **`IsLocked` donde no corresponde es tan confuso como el `Failed` que
    /// estaba antes.** Un `IsLocked` manda al cliente a un camino de desbloqueo
    /// que no va a funcionar, así que lo que no lee un secreto tiene que seguir
    /// contestando lo de siempre:
    ///
    /// - `SearchItems` devuelve vacío —que es lo que el estándar dice para una
    ///   colección bloqueada— y no un error;
    /// - `ReadAlias` contesta la ruta de la colección, bloqueada o no;
    /// - `CreateItem` con la base del disco sin descifrar **no** es un bloqueo de
    ///   la colección: la colección puede estar abierta y consultable, lo que no
    ///   se puede es escribir un archivo que ya hay. Eso sigue siendo `Failed`,
    ///   con el texto entero que dice qué hacer.
    #[tokio::test]
    async fn con_el_llavero_bloqueado_solo_lo_que_lee_un_secreto_responde_is_locked() {
        let _sesion = estado_de_la_sesion().lock().await;
        // Hay una base en el disco que esta sesión no abre: la escritura queda
        // bloqueada con un motivo que **no** es la falta de contraseña maestra.
        let _escritura = EscrituraComoEstaba::nuevo();
        let dir = DirDePrueba::nuevo("bloqueo-por-coherencia");
        let ruta = dir.ruta().join("keyring.db");
        base_con_una_entrada(&ruta, "la-buena").await;
        let carga = items_from_disk(&ruta, Some("la-mala"))
            .await
            .expect("no poder descifrar todavía no es un fallo");
        assert!(carga.undecrypted);
        seed_items(carga);
        assert!(writes_blocked().is_some(), "arrancó sin poder escribir");

        // Con la contraseña maestra puesta, la colección **no** está bloqueada:
        // se puede leer. Lo que no se puede es guardar.
        let _abierta = sesion_abierta();
        let (demonio, cliente) = llavero().await;
        let sesion = OwnedObjectPath::try_from(SESION).unwrap();

        let leido = llamar(&cliente, ITEM, IFACE_ITEM, "GetSecret", &(&sesion,)).await;
        assert!(
            leido.is_ok(),
            "con la contraseña maestra el secreto se lee: una base sin descifrar en el disco no \
             bloquea la lectura"
        );

        // Ahora sí, bloqueada: `SearchItems` vacío y `ReadAlias` con la ruta.
        let bloqueadas = bloquear(&cliente).await;
        assert_eq!(bloqueadas.len(), 1, "la colección del login se bloqueó");

        let respuesta = llamar(
            &cliente,
            COLECCION_DEL_LOGIN,
            IFACE_COLECCION,
            "SearchItems",
            &(HashMap::<String, String>::new(),),
        )
        .await
        .expect(
            "una búsqueda no lee un secreto, y con la colección bloqueada tampoco se avisa \
                  con un `IsLocked`: contesta las rutas y cada cliente mira el `Locked` de lo que \
                  encuentra",
        );
        let encontrados: Vec<OwnedObjectPath> = respuesta.body().deserialize().expect("respuesta");
        assert_eq!(
            encontrados,
            vec![OwnedObjectPath::try_from(ITEM).unwrap()],
            "la búsqueda de una colección devuelve sus ítems, esté bloqueada o no"
        );

        let respuesta = llamar(
            &cliente,
            SERVICIO,
            IFACE_SERVICIO,
            "ReadAlias",
            &("default",),
        )
        .await
        .expect("leer un alias no toca un secreto");
        let alias: OwnedObjectPath = respuesta.body().deserialize().expect("respuesta");
        assert_eq!(
            alias.as_str(),
            COLECCION_DEL_LOGIN,
            "`ReadAlias` contesta la ruta también con la colección bloqueada"
        );

        // Y guardar con la base del disco sin descifrar no es `IsLocked`.
        let error = llamar(
            &cliente,
            COLECCION_DEL_LOGIN,
            IFACE_COLECCION,
            "CreateItem",
            &(
                HashMap::from([(
                    "org.freedesktop.Secret.Item.Label".to_string(),
                    Value::from("el nuevo"),
                )]),
                SecretStruct {
                    session: sesion,
                    parameters: Vec::new(),
                    value: "0".repeat(64).into_bytes(),
                    content_type: "text/plain".into(),
                },
                true,
            ),
        )
        .await
        .expect_err("no se puede guardar sobre una base sin descifrar");
        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.Failed",
            "«la base del disco no está descifrada» no es un bloqueo de la colección: mandar a \
             desbloquear no la abre, así que no puede ser `IsLocked`"
        );
        drop(demonio);
    }

    /// Un `Failed` cualquiera no es un bloqueo, y el texto no cambia el nombre:
    /// el nombre lo decide el estado del llavero.
    #[test]
    fn el_nombre_del_error_lo_decide_el_variante_y_no_el_texto() {
        use zbus::DBusError as _;

        let bloqueado = SecretError::IsLocked("cualquier cosa".into());
        assert_eq!(
            bloqueado.name().as_str(),
            "org.freedesktop.Secret.Error.IsLocked"
        );
        for texto in [
            "el llavero está bloqueado",
            "collection is locked",
            "",
            "no se pudo leer el secreto",
        ] {
            assert_eq!(
                SecretError::IsLocked(texto.into()).name().as_str(),
                "org.freedesktop.Secret.Error.IsLocked",
                "el texto {texto:?} no puede cambiar el nombre"
            );
        }

        assert_eq!(
            SecretError::Plain(dbus_err("la base del disco está sin descifrar"))
                .name()
                .as_str(),
            "org.freedesktop.DBus.Error.Failed",
            "todo lo que no es un bloqueo conserva el nombre que ya tenía"
        );
    }

    // ── Después de un `passwd`: la base sigue con la contraseña anterior (#38) ──
    //
    // La contraseña con la que se inicia sesión la validó PAM, así que si no abre
    // la base no es un error de tipeo: la base está cifrada con la contraseña
    // anterior de la cuenta. Sin esto el llavero quedaba bloqueado para siempre,
    // con un mensaje que mandaba a volver a iniciar sesión —que no arregla nada—.
    //
    // Todas estas pruebas usan la base de `keyring_path()`, que en las pruebas es
    // un temporal del proceso, y el estado global (maestra, login rechazado,
    // intentos, bloqueo de escritura): van en fila con [`estado_de_la_sesion`] y
    // [`EstadoDelLogin`] lo deja como estaba.

    /// La ruta del desbloqueo de D-Bus, como la usa el diálogo.
    const RUTA_DEL_DESBLOQUEO: &str = "/org/vasak/keyring";
    const IFACE_DEL_DESBLOQUEO: &str = "org.vasak.Keyring";

    /// Deja el estado del desbloqueo limpio al entrar y al salir: sin maestra, sin
    /// login rechazado, sin intentos fallidos, sin bloqueo de escritura y sin base
    /// —ni apartadas— en la ruta de las pruebas.
    pub(crate) struct EstadoDelLogin {
        _sesion: Sesion,
        _escritura: EscrituraComoEstaba,
    }

    impl EstadoDelLogin {
        pub(crate) fn limpio() -> Self {
            let estado = Self {
                _sesion: sesion_cerrada(),
                _escritura: EscrituraComoEstaba::nuevo(),
            };
            Self::barrer();
            estado
        }

        fn barrer() {
            forget_rejected_login();
            note_successful_unlock();
            unblock_writes();
            for apartada in apartadas() {
                let _ = std::fs::remove_file(apartada);
            }
            let _ = std::fs::remove_file(base_de_las_pruebas());
            let _ = std::fs::remove_file(machine_sidecar_path(&base_de_las_pruebas()));
        }
    }

    impl Drop for EstadoDelLogin {
        fn drop(&mut self) {
            Self::barrer();
        }
    }

    pub(crate) fn base_de_las_pruebas() -> PathBuf {
        let ruta = keyring_path().expect("en las pruebas siempre hay ruta");
        assert!(
            ruta.starts_with(std::env::temp_dir()),
            "la prueba no arranca: la base iría a {}",
            ruta.display()
        );
        ruta
    }

    /// Los `keyring.db.apartada-*` que hay al lado de la base de las pruebas.
    fn apartadas() -> Vec<PathBuf> {
        let base = base_de_las_pruebas();
        let Some(dir) = base.parent() else {
            return Vec::new();
        };
        let Ok(entradas) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        entradas
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("keyring.db.apartada-"))
            })
            .collect()
    }

    /// Una base de verdad en la ruta de las pruebas, cifrada con `password`.
    async fn base_cifrada_con(password: &str) -> Vec<u8> {
        let ruta = base_de_las_pruebas();
        if let Some(dir) = ruta.parent() {
            std::fs::create_dir_all(dir).expect("no se pudo crear el directorio de la base");
        }
        base_con_una_entrada(&ruta, password).await;
        std::fs::read(&ruta).expect("la base recién escrita")
    }

    /// El desbloqueo de PAM y del diálogo sobre una conexión punto a punto, con
    /// el estado de un demonio recién arrancado. Las conexiones se devuelven
    /// para que sigan vivas mientras dure la prueba.
    async fn desbloqueo() -> (
        PamUnlockInterface,
        Arc<Mutex<KeyringState>>,
        zbus::Connection,
        zbus::Connection,
    ) {
        let estado = Arc::new(Mutex::new(KeyringState::new()));
        let (extremo_del_demonio, extremo_del_cliente) = tokio::net::UnixStream::pair().unwrap();
        let demonio = zbus::connection::Builder::unix_stream(extremo_del_demonio)
            .server(zbus::Guid::generate())
            .unwrap()
            .p2p()
            .build();
        let cliente = zbus::connection::Builder::unix_stream(extremo_del_cliente)
            .p2p()
            .build();
        let (demonio, cliente) = tokio::join!(demonio, cliente);
        let demonio = demonio.expect("no se pudo levantar el bus de la prueba");
        let cliente = cliente.expect("no se pudo levantar el cliente de la prueba");
        let desbloqueo = PamUnlockInterface::new(Arc::clone(&estado), demonio.clone());
        (desbloqueo, estado, demonio, cliente)
    }

    pub(crate) fn maestra_en_memoria() -> Option<String> {
        master_store()
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|pw| pw.as_str().to_string()))
    }

    #[tokio::test]
    async fn una_contrasena_del_login_que_no_abre_la_base_queda_anotada() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        base_cifrada_con("la-vieja").await;
        let (desbloqueo, _estado, _demonio, _cliente) = desbloqueo().await;

        let abierto = desbloqueo
            .aplicar_desde_el_login("la-nueva", true)
            .await
            .expect("una contraseña que no abre no es un error");

        assert!(
            !abierto,
            "la contraseña nueva no abre una base cifrada con la vieja"
        );
        assert_eq!(
            rejected_login().as_deref().map(String::as_str),
            Some("la-nueva"),
            "la contraseña del inicio de sesión que no abrió tiene que quedar anotada"
        );
        assert_eq!(
            maestra_en_memoria(),
            None,
            "no se adopta una maestra que no abre"
        );
    }

    #[tokio::test]
    async fn sin_base_la_contrasena_del_login_no_queda_anotada_como_rechazada() {
        // Una máquina nueva: no hay nada que la contraseña no haya abierto.
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let (desbloqueo, _estado, _demonio, _cliente) = desbloqueo().await;

        let abierto = desbloqueo
            .aplicar_desde_el_login("la-nueva", true)
            .await
            .expect("sin base, la contraseña del login se adopta");

        assert!(abierto);
        assert!(rejected_login().is_none(), "sin base no hay nada rechazado");
    }

    #[tokio::test]
    async fn una_contrasena_equivocada_en_el_dialogo_no_cuenta_como_login_rechazado() {
        // Lo que se anota es la del inicio de sesión, que validó PAM; una
        // equivocada en el diálogo es un error de tipeo y no dice nada de la base.
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        base_cifrada_con("la-vieja").await;
        let (desbloqueo, _estado, _demonio, _cliente) = desbloqueo().await;

        let abierto = desbloqueo
            .aplicar("cualquiera")
            .await
            .expect("una contraseña que no abre no es un error");

        assert!(!abierto);
        assert!(rejected_login().is_none());
    }

    #[tokio::test]
    async fn abrir_con_la_contrasena_anterior_deja_la_base_cifrada_con_la_del_login() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        base_cifrada_con("la-vieja").await;
        let (desbloqueo, estado, _demonio, _cliente) = desbloqueo().await;

        assert!(!desbloqueo
            .aplicar_desde_el_login("la-nueva", true)
            .await
            .unwrap());
        let abierto = desbloqueo
            .aplicar("la-vieja")
            .await
            .expect("la contraseña anterior abre la base");
        assert!(abierto, "la contraseña anterior tiene que abrir la base");

        let crudo = std::fs::read(base_de_las_pruebas()).expect("la base sigue en su lugar");
        let recifrada = crypto::decrypt_database(&crudo, "la-nueva").expect(
            "después de abrirla con la anterior, la base tiene que abrir con la del inicio de \
             sesión: si no, el próximo inicio de sesión vuelve a dejarla bloqueada",
        );
        assert_eq!(recifrada.items.len(), 1, "no se pierde lo que había");
        assert_eq!(recifrada.items[0].secret, b"el secreto de la persona");
        assert!(
            crypto::decrypt_database(&crudo, "la-vieja").is_err(),
            "la contraseña anterior ya no tiene que abrirla"
        );

        assert_eq!(
            maestra_en_memoria().as_deref(),
            Some("la-nueva"),
            "lo que se guarde en el resto de la sesión va con la del inicio de sesión"
        );
        assert!(rejected_login().is_none(), "ya no hay nada rechazado");
        assert_eq!(
            estado.lock().await.items.len(),
            1,
            "la colección quedó cargada"
        );
    }

    #[test]
    fn si_no_se_puede_escribir_el_recifrado_vuelve_a_la_maestra_anterior() {
        // La base del disco sigue cifrada con la anterior: quedarse con la nueva
        // en memoria haría que el próximo guardado la cifrara con otra a medias.
        let _sesion = estado_de_la_sesion().blocking_lock();
        let _estado = EstadoDelLogin::limpio();
        set_master_password("la-vieja");
        let dir = DirDePrueba::nuevo("recifrado-sin-escribir");
        let archivo = dir.ruta().join("keyring.db");
        std::fs::write(&archivo, b"soy un archivo").unwrap();
        // Debajo de un archivo no se puede escribir, sea cual sea el uid.
        let imposible = archivo.join("keyring.db");

        reencrypt(&imposible, &[], "la-nueva", "la-vieja")
            .expect_err("no se puede escribir debajo de un archivo");

        assert_eq!(maestra_en_memoria().as_deref(), Some("la-vieja"));
    }

    #[test]
    fn apartar_renombra_la_base_sin_tocar_su_contenido() {
        let dir = DirDePrueba::nuevo("apartar");
        let base = dir.ruta().join("keyring.db");
        std::fs::write(&base, b"la base de la persona").unwrap();

        let apartada = set_aside(&base, 42).expect("apartar una base que existe");

        assert_eq!(apartada, dir.ruta().join("keyring.db.apartada-42"));
        assert!(!base.exists(), "la base ya no está en su lugar");
        assert_eq!(
            std::fs::read(&apartada).unwrap(),
            b"la base de la persona",
            "lo apartado es la base tal cual"
        );
    }

    #[test]
    fn apartar_no_pisa_una_base_apartada_antes() {
        let dir = DirDePrueba::nuevo("apartar-dos-veces");
        let base = dir.ruta().join("keyring.db");
        let anterior = dir.ruta().join("keyring.db.apartada-42");
        std::fs::write(&base, b"la de ahora").unwrap();
        std::fs::write(&anterior, b"la apartada antes").unwrap();

        set_aside(&base, 42).expect_err("no se puede pisar una base apartada");

        assert_eq!(std::fs::read(&anterior).unwrap(), b"la apartada antes");
        assert_eq!(std::fs::read(&base).unwrap(), b"la de ahora");
    }

    // ── El `Created` de la colección es estable (#62) ──

    #[test]
    fn la_primera_vez_el_created_queda_guardado_y_en_0600() {
        let dir = DirDePrueba::nuevo("created-primera");
        let base = dir.ruta().join("keyring.db");

        assert_eq!(collection_created_in(&base, 1_000), 1_000);

        let marca = dir.ruta().join("keyring.db.created");
        assert_eq!(std::fs::read_to_string(&marca).unwrap(), "1000");
        assert_eq!(
            std::fs::metadata(&marca).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn las_marcas_de_al_lado_de_la_base_no_comparten_temporal() {
        // `keyring.db.created` y `keyring.db.machine` caían en el mismo
        // `keyring.db.tmp`: dos escrituras a la vez se pisaban y una marca
        // quedaba con el contenido de la otra, o sin archivo.
        let dir = DirDePrueba::nuevo("marcas-concurrentes");
        let base = dir.ruta().join("keyring.db");
        let created = created_sidecar_path(&base);
        let machine = machine_sidecar_path(&base);
        let barrera = std::sync::Arc::new(std::sync::Barrier::new(2));

        for vuelta in 0..300 {
            let (c, m) = (format!("{}", 1000 + vuelta), format!("maquina-{vuelta}"));
            let escritor = |ruta: std::path::PathBuf, contenido: String| {
                let barrera = barrera.clone();
                std::thread::spawn(move || {
                    barrera.wait();
                    write_atomically(&ruta, contenido.as_bytes())
                })
            };
            let a = escritor(created.clone(), c.clone());
            let b = escritor(machine.clone(), m.clone());
            a.join().unwrap().expect("la marca de created se escribe");
            b.join()
                .unwrap()
                .expect("la marca de machine-id se escribe");

            assert_eq!(
                std::fs::read_to_string(&created).unwrap(),
                c,
                "vuelta {vuelta}"
            );
            assert_eq!(
                std::fs::read_to_string(&machine).unwrap(),
                m,
                "vuelta {vuelta}"
            );
        }
    }

    #[test]
    fn con_el_reloj_en_cero_no_se_escribe_una_marca_que_no_se_puede_leer() {
        let dir = DirDePrueba::nuevo("created-reloj-en-cero");
        let base = dir.ruta().join("keyring.db");

        assert_eq!(collection_created_in(&base, 0), 0);
        assert!(!created_sidecar_path(&base).exists());
        // Y cuando el reloj anda, la marca se crea con el valor bueno.
        assert_eq!(collection_created_in(&base, 5_000), 5_000);
        assert_eq!(collection_created_in(&base, 9_000), 5_000);
    }

    #[test]
    fn un_reinicio_del_demonio_no_cambia_el_created() {
        // Lo que rompía a vasak-accounts: cada arranque registraba la colección
        // con `now()`, así que la identidad `ruta + Created` cambiaba aunque
        // el llavero conservara todos los ítems.
        let dir = DirDePrueba::nuevo("created-reinicio");
        let base = dir.ruta().join("keyring.db");

        let primero = collection_created_in(&base, 1_000);
        let despues_de_reiniciar = collection_created_in(&base, 9_999);

        assert_eq!(primero, 1_000);
        assert_eq!(despues_de_reiniciar, 1_000);
    }

    #[test]
    fn una_marca_vacia_rota_o_en_cero_se_reemplaza() {
        for contenido in ["", "   \n", "no es un número", "0", "-5", "1.5"] {
            let dir = DirDePrueba::nuevo("created-rota");
            let base = dir.ruta().join("keyring.db");
            std::fs::write(dir.ruta().join("keyring.db.created"), contenido).unwrap();

            assert_eq!(
                collection_created_in(&base, 2_000),
                2_000,
                "con la marca {contenido:?} la identidad no puede quedar en cero"
            );
            assert_eq!(collection_created_in(&base, 3_000), 2_000);
        }
    }

    #[test]
    fn la_marca_se_lee_aunque_tenga_un_salto_de_linea() {
        let dir = DirDePrueba::nuevo("created-salto");
        let base = dir.ruta().join("keyring.db");
        std::fs::write(dir.ruta().join("keyring.db.created"), "1234\n").unwrap();

        assert_eq!(collection_created_in(&base, 9_999), 1_234);
    }

    #[test]
    fn si_no_se_puede_escribir_la_marca_igual_hay_created() {
        // Un directorio donde la marca no cabe: el demonio tiene que registrar
        // la colección igual, con el valor de esta vez.
        let dir = DirDePrueba::nuevo("created-sin-escribir");
        let archivo = dir.ruta().join("es-un-archivo");
        std::fs::write(&archivo, b"x").unwrap();
        let base = archivo.join("keyring.db");

        assert_eq!(collection_created_in(&base, 4_000), 4_000);
    }

    #[test]
    fn apartar_la_base_empieza_otra_identidad() {
        // La base apartada se lleva sus ítems: la colección de la que viene es
        // otra, y quien ató su clave a la vieja tiene que verlo.
        let dir = DirDePrueba::nuevo("created-apartar");
        let base = dir.ruta().join("keyring.db");
        std::fs::write(&base, b"la base").unwrap();
        assert_eq!(collection_created_in(&base, 1_000), 1_000);

        set_aside(&base, 42).expect("apartar");

        assert!(!dir.ruta().join("keyring.db.created").exists());
        assert_eq!(collection_created_in(&base, 5_000), 5_000);
    }

    #[tokio::test]
    async fn re_cifrar_la_base_no_cambia_el_created() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _cerrada = sesion_cerrada();
        let dir = DirDePrueba::nuevo("created-rekey");
        let ruta = dir.ruta().join("keyring.db");
        base_con_una_entrada(&ruta, "la-vieja").await;
        assert_eq!(collection_created_in(&ruta, 1_000), 1_000);

        let resultado = rekey_en(&ruta, "la-vieja", "la-nueva").await;

        assert!(matches!(resultado, RekeyResultado::Hecho));
        assert_eq!(
            collection_created_in(&ruta, 7_000),
            1_000,
            "un re-cifrado cambia la clave de la base, no la colección"
        );
    }

    #[tokio::test]
    async fn reset_no_aparta_nada_con_el_llavero_abierto() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let original = base_cifrada_con("la-vieja").await;
        let (desbloqueo, _estado, _demonio, _cliente) = desbloqueo().await;
        remember_rejected_login("la-nueva");
        set_master_password("la-vieja");

        desbloqueo
            .apartar_y_empezar()
            .await
            .expect_err("con el llavero abierto no hay nada que apartar");

        assert_eq!(std::fs::read(base_de_las_pruebas()).unwrap(), original);
        assert!(apartadas().is_empty(), "no se apartó nada");
        assert_eq!(maestra_en_memoria().as_deref(), Some("la-vieja"));
    }

    #[tokio::test]
    async fn reset_no_aparta_nada_sin_una_contrasena_del_login_rechazada() {
        // Sin eso, cualquiera en la sesión podría apartar el llavero bloqueado y
        // elegir con qué se cifra el nuevo.
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let original = base_cifrada_con("la-vieja").await;
        let (desbloqueo, _estado, _demonio, _cliente) = desbloqueo().await;

        desbloqueo
            .apartar_y_empezar()
            .await
            .expect_err("sin contraseña del login rechazada no se aparta nada");

        assert_eq!(std::fs::read(base_de_las_pruebas()).unwrap(), original);
        assert!(apartadas().is_empty(), "no se apartó nada");
        assert_eq!(maestra_en_memoria(), None, "el llavero sigue bloqueado");
    }

    #[tokio::test]
    async fn reset_aparta_la_base_y_empieza_una_con_la_contrasena_del_login() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let original = base_cifrada_con("la-vieja").await;
        let (desbloqueo, estado, _demonio, _cliente) = desbloqueo().await;
        assert!(!desbloqueo
            .aplicar_desde_el_login("la-nueva", true)
            .await
            .unwrap());

        let apartada = desbloqueo
            .apartar_y_empezar()
            .await
            .expect("con el llavero bloqueado y el login rechazado se aparta");

        let apartada = PathBuf::from(apartada);
        assert_eq!(apartadas(), vec![apartada.clone()]);
        assert_eq!(
            std::fs::read(&apartada).unwrap(),
            original,
            "no se borra nada: la base queda al lado, tal cual"
        );
        assert_eq!(maestra_en_memoria().as_deref(), Some("la-nueva"));
        assert!(rejected_login().is_none());
        assert!(
            estado.lock().await.items.is_empty(),
            "el llavero nuevo empieza vacío"
        );

        // Y lo que se guarde ahora abre con la del inicio de sesión.
        write_to(&base_de_las_pruebas(), &[entrada(b"lo nuevo")])
            .expect("el llavero nuevo se puede escribir");
        let crudo = std::fs::read(base_de_las_pruebas()).unwrap();
        assert!(crypto::decrypt_database(&crudo, "la-nueva").is_ok());
    }

    #[test]
    fn si_no_se_puede_quitar_la_marca_no_se_aparta_nada() {
        // Una marca que no se puede borrar (acá, un directorio con algo
        // adentro) no puede dejar que `Reset` conteste que salió bien con la
        // identidad vieja puesta en la base nueva.
        let dir = DirDePrueba::nuevo("apartar-marca-trabada");
        let base = dir.ruta().join("keyring.db");
        std::fs::write(&base, b"la base").unwrap();
        let marca = dir.ruta().join("keyring.db.created");
        std::fs::create_dir(&marca).unwrap();
        std::fs::write(marca.join("x"), b"x").unwrap();

        set_aside(&base, 42).expect_err("sin poder quitar la marca no se aparta");

        assert_eq!(
            std::fs::read(&base).unwrap(),
            b"la base",
            "la base sigue ahí"
        );
        assert!(!dir.ruta().join("keyring.db.apartada-42").exists());
    }

    #[test]
    fn si_falla_mover_la_base_la_marca_vuelve() {
        // Ya existe la apartada: el movimiento se niega antes de quitar nada.
        // Lo que se comprueba es que la base y su identidad quedan como estaban.
        let dir = DirDePrueba::nuevo("apartar-marca-vuelve");
        let base = dir.ruta().join("keyring.db");
        std::fs::write(&base, b"la base").unwrap();
        std::fs::write(dir.ruta().join("keyring.db.apartada-42"), b"otra").unwrap();
        assert_eq!(collection_created_in(&base, 1_000), 1_000);

        set_aside(&base, 42).expect_err("ya hay una apartada con ese número");

        assert_eq!(collection_created_in(&base, 9_000), 1_000);
    }

    #[tokio::test]
    async fn reset_estrena_un_created_en_la_coleccion_que_ya_esta_en_memoria() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        base_cifrada_con("la-vieja").await;
        let base = base_de_las_pruebas();
        std::fs::write(created_sidecar_path(&base), "1000").unwrap();
        let (desbloqueo, estado, _demonio, _cliente) = desbloqueo().await;
        // La colección ya registrada en memoria, con la identidad de la base vieja.
        estado.lock().await.collections.insert(
            "/org/freedesktop/secrets/collection/login".to_string(),
            CollectionInfo {
                label: "Default collection".into(),
                locked: true,
                items: vec![],
                created: 1000,
                modified: 1000,
            },
        );
        assert!(!desbloqueo
            .aplicar_desde_el_login("la-nueva", true)
            .await
            .unwrap());

        desbloqueo
            .apartar_y_empezar()
            .await
            .expect("con el llavero bloqueado y el login rechazado se aparta");

        let nuevo = estado
            .lock()
            .await
            .collections
            .get("/org/freedesktop/secrets/collection/login")
            .map(|c| c.created)
            .expect("la colección del login está registrada");
        assert_ne!(
            nuevo, 1000,
            "la colección nueva no hereda la identidad vieja"
        );
        assert_eq!(
            std::fs::read_to_string(created_sidecar_path(&base))
                .unwrap()
                .trim(),
            nuevo.to_string(),
            "lo que se ve por el bus es lo que queda guardado para el próximo arranque"
        );
    }

    #[tokio::test]
    async fn bloqueado_por_una_contrasena_cambiada_lo_dice_en_vez_de_mandar_a_iniciar_sesion() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();

        assert_eq!(ensure_unlocked(), Err(LOCKED_MESSAGE.to_string()));

        remember_rejected_login("la-nueva");

        let motivo = ensure_unlocked().expect_err("sigue bloqueado");
        assert_eq!(motivo, STALE_LOGIN_MESSAGE);
        assert!(
            motivo.contains("anterior"),
            "el motivo tiene que nombrar la contraseña anterior: {motivo}"
        );
        match escritura_bloqueada() {
            Err(SecretError::IsLocked(texto)) => assert_eq!(texto, STALE_LOGIN_MESSAGE),
            _ => panic!("una escritura bloqueada tiene que contestar IsLocked"),
        }
    }

    /// El contrato con el diálogo: la propiedad que lee por el bus, con ese
    /// nombre. Si cambia, el diálogo deja de enterarse y vuelve a pedir «la
    /// contraseña de tu cuenta», que es la que acaba de fallar.
    #[tokio::test]
    async fn el_dialogo_lee_por_el_bus_si_el_login_fue_rechazado() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let (desbloqueo, _estado, demonio, cliente) = desbloqueo().await;
        demonio
            .object_server()
            .at(RUTA_DEL_DESBLOQUEO, desbloqueo)
            .await
            .expect("no se pudo publicar el desbloqueo");

        assert!(!login_rechazado_por_el_bus(&cliente).await);
        remember_rejected_login("la-nueva");
        assert!(login_rechazado_por_el_bus(&cliente).await);
        forget_rejected_login();
        assert!(!login_rechazado_por_el_bus(&cliente).await);
    }

    async fn login_rechazado_por_el_bus(cliente: &zbus::Connection) -> bool {
        let respuesta = llamar(
            cliente,
            RUTA_DEL_DESBLOQUEO,
            "org.freedesktop.DBus.Properties",
            "Get",
            &(IFACE_DEL_DESBLOQUEO, "LoginPasswordRejected"),
        )
        .await
        .expect("la propiedad LoginPasswordRejected existe");
        let valor: OwnedValue = respuesta.body().deserialize().expect("un valor");
        bool::try_from(valor).expect("un booleano")
    }

    // ── La revisión de seguridad del cambio ──

    /// Un proceso de la sesión (un AppImage confinado al que AppArmor le niega el
    /// archivo pero no el bus) no puede fijar la maestra por D-Bus antes del
    /// primer inicio de sesión: sin base, `Unlock` se rechaza y no adopta nada.
    #[tokio::test]
    async fn el_desbloqueo_por_dbus_sin_base_no_adopta_la_contrasena_del_intruso() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let (desbloqueo, _estado, _demonio, _cliente) = desbloqueo().await;

        let resultado = desbloqueo.aplicar_por_dbus("la-del-intruso").await;

        assert!(
            matches!(resultado, Err(zbus::fdo::Error::AccessDenied(_))),
            "sin base el desbloqueo por D-Bus tiene que negarse, no: {resultado:?}"
        );
        assert!(
            !base_de_las_pruebas().exists(),
            "no se puede haber creado una base con la contraseña del intruso"
        );
        assert_eq!(
            maestra_en_memoria(),
            None,
            "no quedó fijada ninguna maestra"
        );
    }

    /// El contraste: el guard sólo corta el caso sin base; con base, el
    /// desbloqueo por D-Bus abre con la contraseña correcta.
    #[tokio::test]
    async fn el_desbloqueo_por_dbus_con_base_abre_con_la_contrasena_correcta() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        base_cifrada_con("la-vieja").await;
        let (desbloqueo, _estado, _demonio, _cliente) = desbloqueo().await;

        assert!(!desbloqueo.aplicar_por_dbus("la-del-intruso").await.unwrap());
        assert_eq!(maestra_en_memoria(), None);
        assert!(desbloqueo.aplicar_por_dbus("la-vieja").await.unwrap());
        assert_eq!(maestra_en_memoria().as_deref(), Some("la-vieja"));
    }

    /// H1: una entrega por el socket que no viene de root la puede hacer
    /// cualquier proceso de la sesión. Si su rechazo se anotara, el próximo
    /// desbloqueo con la contraseña buena re-cifraría la base con la que eligió
    /// ese proceso.
    #[tokio::test]
    async fn una_entrega_del_propio_uid_que_no_abre_no_queda_anotada() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        base_cifrada_con("la-vieja").await;
        let (desbloqueo, _estado, _demonio, _cliente) = desbloqueo().await;

        let abierto = desbloqueo
            .aplicar_desde_el_login("la-del-intruso", false)
            .await
            .expect("una contraseña que no abre no es un error");
        assert!(!abierto);
        assert!(
            rejected_login().is_none(),
            "sólo cuenta como contraseña del inicio de sesión la que entrega root"
        );

        assert!(desbloqueo.aplicar("la-vieja").await.unwrap());
        let crudo = std::fs::read(base_de_las_pruebas()).unwrap();
        assert!(
            crypto::decrypt_database(&crudo, "la-vieja").is_ok(),
            "la base sigue con la contraseña de la persona"
        );
        assert!(
            crypto::decrypt_database(&crudo, "la-del-intruso").is_err(),
            "un proceso de la sesión no puede elegir con qué queda cifrada la base"
        );
        assert_eq!(maestra_en_memoria().as_deref(), Some("la-vieja"));
    }

    /// H1: con el llavero ya abierto no hay nada que migrar, y una marca anotada
    /// ahí la usaría el próximo desbloqueo para re-cifrar con otra.
    #[tokio::test]
    async fn una_entrega_rechazada_con_el_llavero_ya_abierto_no_queda_anotada() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        base_cifrada_con("la-vieja").await;
        let (desbloqueo, _estado, _demonio, _cliente) = desbloqueo().await;
        assert!(desbloqueo.aplicar("la-vieja").await.unwrap());

        let abierto = desbloqueo
            .aplicar_desde_el_login("otra", true)
            .await
            .expect("una contraseña que no abre no es un error");
        assert!(!abierto);
        assert!(
            rejected_login().is_none(),
            "con una maestra ya adoptada no se anota ningún rechazo"
        );

        assert!(desbloqueo.aplicar("la-vieja").await.unwrap());
        let crudo = std::fs::read(base_de_las_pruebas()).unwrap();
        assert!(crypto::decrypt_database(&crudo, "la-vieja").is_ok());
        assert!(crypto::decrypt_database(&crudo, "otra").is_err());
        assert_eq!(maestra_en_memoria().as_deref(), Some("la-vieja"));
    }

    /// H1, la regla sola: hacen falta las cuatro condiciones.
    #[test]
    fn el_rechazo_se_anota_solo_si_vino_de_root_sin_maestra_y_con_base() {
        let rechazo: Result<bool, zbus::fdo::Error> = Ok(false);
        let abrio: Result<bool, zbus::fdo::Error> = Ok(true);
        let fallo: Result<bool, zbus::fdo::Error> = Err(dbus_err("demasiados intentos"));

        assert!(should_remember_rejection(&rechazo, true, false, true));

        assert!(
            !should_remember_rejection(&abrio, true, false, true),
            "abrió"
        );
        assert!(
            !should_remember_rejection(&fallo, true, false, true),
            "error"
        );
        assert!(
            !should_remember_rejection(&rechazo, false, false, true),
            "no vino de root"
        );
        assert!(
            !should_remember_rejection(&rechazo, true, true, true),
            "ya había una maestra"
        );
        assert!(
            !should_remember_rejection(&rechazo, true, false, false),
            "no hay base"
        );
    }

    /// M1: `Reset` sólo lo pide el diálogo, y la comparación es exacta.
    #[test]
    fn solo_el_dialogo_del_llavero_puede_pedir_reset() {
        assert!(is_the_prompter("/usr/bin/vasak-keyring-prompt"));
        for otro in [
            "",
            "vasak-keyring-prompt",
            "/tmp/vasak-keyring-prompt",
            "/usr/local/bin/vasak-keyring-prompt",
            "/usr/bin/vasak-keyring-prompt.malicioso",
            "/usr/bin/vasak-keyring-prompt ",
            "/usr/bin/vasak-keyring",
            "/usr/bin/python3",
        ] {
            assert!(!is_the_prompter(otro), "{otro:?} no es el diálogo");
        }
    }

    /// #72: la identidad sola no alcanza. Un emisor que SÍ es el diálogo pero no
    /// trae un nonce de lanzamiento vivo (el que se cuela por `execve`) se rechaza.
    #[test]
    fn la_puerta_del_dialogo_exige_un_nonce_de_lanzamiento_vivo() {
        const PROMPTER: &str = "/usr/bin/vasak-keyring-prompt";
        let nonce = nuevo_nonce_de_prompt();
        assert!(nonce_de_prompt_valido(&nonce));
        assert!(prompt_autorizado(PROMPTER, &nonce));
        // La identidad sigue contando: con un nonce vivo, otro ejecutable no pasa.
        assert!(!prompt_autorizado("/usr/bin/otra-cosa", &nonce));

        olvidar_nonce_de_prompt(&nonce);
        assert!(!nonce_de_prompt_valido(&nonce));
        assert!(!prompt_autorizado(PROMPTER, &nonce));

        // Sin nonce o con uno inventado, aunque el ejecutable sea el diálogo.
        assert!(!prompt_autorizado(PROMPTER, ""));
        assert!(!prompt_autorizado(PROMPTER, "nonce-que-no-existe"));
    }

    /// #72: el nonce llega al diálogo por stdin, tal cual, y el status del hijo
    /// se propaga; si el binario no existe no arranca y se devuelve `None`.
    #[tokio::test]
    async fn el_nonce_viaja_por_stdin_al_dialogo() {
        if !std::path::Path::new("/bin/sh").exists() {
            println!("sin /bin/sh: se salta la prueba del nonce por stdin");
            return;
        }
        let compara = |esperado: &str| {
            let mut cmd = tokio::process::Command::new("sh");
            cmd.arg("-c")
                .arg(format!("IFS= read -r got; [ \"$got\" = \"{esperado}\" ]"));
            cmd
        };
        assert_eq!(
            PromptInterface::correr_con_nonce(compara("el-nonce"), "el-nonce").await,
            Some(true),
            "el hijo debe leer el nonce exacto por stdin"
        );
        assert_eq!(
            PromptInterface::correr_con_nonce(compara("otro"), "el-nonce").await,
            Some(false),
            "un status de fallo se propaga"
        );
        let inexistente = tokio::process::Command::new("/no/existe/binario");
        assert_eq!(
            PromptInterface::correr_con_nonce(inexistente, "el-nonce").await,
            None
        );
    }

    /// Cada lanzamiento recibe un nonce distinto: uno viejo no vale por otro.
    #[test]
    fn cada_lanzamiento_del_dialogo_recibe_un_nonce_distinto() {
        let a = nuevo_nonce_de_prompt();
        let b = nuevo_nonce_de_prompt();
        assert_ne!(a, b);
        olvidar_nonce_de_prompt(&a);
        assert!(!nonce_de_prompt_valido(&a));
        assert!(nonce_de_prompt_valido(&b));
        olvidar_nonce_de_prompt(&b);
    }

    /// M1, por el bus: un `Reset` de otro programa —acá, el binario de las
    /// pruebas— se rechaza con `AccessDenied` aunque se den las condiciones para
    /// apartar, y la base no se toca.
    #[tokio::test]
    async fn un_reset_que_no_viene_del_dialogo_se_rechaza_y_no_aparta_la_base() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let original = base_cifrada_con("la-vieja").await;
        let (desbloqueo, _estado, demonio, cliente) = desbloqueo().await;
        assert!(!desbloqueo
            .aplicar_desde_el_login("la-nueva", true)
            .await
            .unwrap());
        assert!(
            rejected_login().is_some(),
            "las condiciones para apartar están"
        );
        demonio
            .object_server()
            .at(RUTA_DEL_DESBLOQUEO, desbloqueo)
            .await
            .expect("no se pudo publicar el desbloqueo");
        // El bus le atribuye a quien llama el pid de este proceso: el
        // ejecutable que lee el demonio es el de las pruebas.
        test_bus::publicar(
            &cliente,
            BusFalso::nuevo(Some(":1.42"), Some(std::process::id())),
        )
        .await;
        test_bus::calentar(&demonio).await;

        let peticion = test_bus::armar(
            RUTA_DEL_DESBLOQUEO,
            IFACE_DEL_DESBLOQUEO,
            "Reset",
            Some(":1.42"),
            &("nonce-de-prueba",),
        );
        let serial = peticion.header().primary().serial_num();
        let mut salientes = zbus::MessageStream::from(&cliente);
        cliente
            .send(&peticion)
            .await
            .expect("no se pudo mandar Reset");
        let error = como_resultado(test_bus::primera_respuesta(&mut salientes, serial).await)
            .expect_err("un Reset que no viene del diálogo no se acepta");

        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        assert_eq!(
            std::fs::read(base_de_las_pruebas()).unwrap(),
            original,
            "la base sigue en su lugar, tal cual"
        );
        assert!(apartadas().is_empty(), "no se apartó nada");
        assert!(
            rejected_login().is_some(),
            "y la marca sigue para el diálogo"
        );
    }

    /// Por el bus: un `Unlock` de otro programa —acá, el binario de las
    /// pruebas— se rechaza con `AccessDenied` aunque todavía no haya base, que es
    /// cuando la contraseña que llega se adoptaría como la maestra de la nueva. El
    /// llavero queda cerrado y no se crea nada.
    #[tokio::test]
    async fn un_unlock_que_no_viene_del_dialogo_se_rechaza_y_no_adopta_maestra() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        assert!(!base_de_las_pruebas().exists(), "máquina nueva: sin base");
        let (desbloqueo, _estado, demonio, cliente) = desbloqueo().await;
        demonio
            .object_server()
            .at(RUTA_DEL_DESBLOQUEO, desbloqueo)
            .await
            .expect("no se pudo publicar el desbloqueo");
        test_bus::publicar(
            &cliente,
            BusFalso::nuevo(Some(":1.42"), Some(std::process::id())),
        )
        .await;
        test_bus::calentar(&demonio).await;

        let peticion = test_bus::armar(
            RUTA_DEL_DESBLOQUEO,
            IFACE_DEL_DESBLOQUEO,
            "Unlock",
            Some(":1.42"),
            &("la-del-atacante", "nonce-de-prueba"),
        );
        let serial = peticion.header().primary().serial_num();
        let mut salientes = zbus::MessageStream::from(&cliente);
        cliente
            .send(&peticion)
            .await
            .expect("no se pudo mandar Unlock");
        let error = como_resultado(test_bus::primera_respuesta(&mut salientes, serial).await)
            .expect_err("un Unlock que no viene del diálogo no se acepta");

        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        assert_eq!(maestra_en_memoria(), None, "no se adoptó ninguna maestra");
        assert!(
            !base_de_las_pruebas().exists(),
            "no se creó la base con la contraseña del atacante"
        );
    }

    /// Por el bus: si el bus no da el pid de quien llama no se sabe quién es, y
    /// para la puerta eso es un no: `AccessDenied`, sin adoptar maestra ni crear la
    /// base aunque todavía no exista.
    #[tokio::test]
    async fn un_unlock_sin_pid_del_bus_se_rechaza_y_no_adopta_maestra() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        assert!(!base_de_las_pruebas().exists(), "máquina nueva: sin base");
        let (desbloqueo, _estado, demonio, cliente) = desbloqueo().await;
        demonio
            .object_server()
            .at(RUTA_DEL_DESBLOQUEO, desbloqueo)
            .await
            .expect("no se pudo publicar el desbloqueo");
        test_bus::publicar(&cliente, BusFalso::nuevo(Some(":1.42"), None)).await;
        test_bus::calentar(&demonio).await;

        let peticion = test_bus::armar(
            RUTA_DEL_DESBLOQUEO,
            IFACE_DEL_DESBLOQUEO,
            "Unlock",
            Some(":1.42"),
            &("la-del-atacante", "nonce-de-prueba"),
        );
        let serial = peticion.header().primary().serial_num();
        let mut salientes = zbus::MessageStream::from(&cliente);
        cliente
            .send(&peticion)
            .await
            .expect("no se pudo mandar Unlock");
        let error = como_resultado(test_bus::primera_respuesta(&mut salientes, serial).await)
            .expect_err("un Unlock de alguien sin pid no se acepta");

        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        assert_eq!(maestra_en_memoria(), None, "no se adoptó ninguna maestra");
        assert!(
            !base_de_las_pruebas().exists(),
            "no se creó la base con la contraseña del atacante"
        );
    }

    /// L1: el turno lo toman los tres caminos, y el del login llama por dentro
    /// al desbloqueo: si lo hiciera por el que vuelve a tomar el turno, se
    /// quedaría esperándose a sí mismo para siempre.
    #[tokio::test]
    async fn el_turno_del_desbloqueo_no_se_traba_consigo_mismo() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        base_cifrada_con("la-vieja").await;
        let (desbloqueo, _estado, _demonio, _cliente) = desbloqueo().await;
        let plazo = std::time::Duration::from_secs(10);

        let rechazado =
            tokio::time::timeout(plazo, desbloqueo.aplicar_desde_el_login("la-nueva", true))
                .await
                .expect("aplicar_desde_el_login se trabó con el turno")
                .unwrap();
        assert!(!rechazado);
        assert!(
            unlock_turn().try_lock().is_ok(),
            "al terminar, el turno queda libre"
        );

        tokio::time::timeout(plazo, desbloqueo.apartar_y_empezar())
            .await
            .expect("apartar_y_empezar se trabó con el turno")
            .expect("con el login rechazado se aparta");
        assert!(unlock_turn().try_lock().is_ok());

        let abierto = tokio::time::timeout(plazo, desbloqueo.aplicar("la-nueva"))
            .await
            .expect("aplicar se trabó con el turno")
            .unwrap();
        assert!(abierto);
        assert!(unlock_turn().try_lock().is_ok());
    }

    // ── El turno de guardado ──
    //
    // Cada camino que guarda saca una foto de `state.items` y después la escribe
    // con la maestra que haya en memoria **al escribir**. Sin un turno que cubra
    // las dos cosas, un guardado que sacó su foto antes del re-cifrado de
    // vasak-keyring#38 la escribía después, con la maestra nueva, encima de la
    // base migrada; y entre dos guardados cualesquiera ganaba la foto más vieja.

    /// Hace avanzar `guardado` todo lo que pueda sin esperar a nadie y dice si
    /// terminó.
    ///
    /// Es determinista: el runtime de las pruebas es de un solo hilo, así que en
    /// esa pasada el guardado sólo puede pararse en un candado tomado. Ninguno de
    /// los caminos que guardan tiene otra espera entre la foto y la escritura.
    async fn termina_sin_esperar<F: std::future::Future>(
        guardado: &mut std::pin::Pin<&mut F>,
    ) -> bool {
        futures_util::poll!(guardado.as_mut()).is_ready()
    }

    /// Una sesión abierta sobre una máquina nueva: sin base en el disco, la
    /// contraseña se adopta y la colección del login queda publicada y vacía.
    async fn llavero_abierto_sin_base() -> (
        PamUnlockInterface,
        Arc<Mutex<KeyringState>>,
        zbus::Connection,
        zbus::Connection,
    ) {
        let (desbloqueo, estado, demonio, cliente) = desbloqueo().await;
        assert!(desbloqueo
            .aplicar("la-de-la-prueba")
            .await
            .expect("sin base, la contraseña se adopta"));
        (desbloqueo, estado, demonio, cliente)
    }

    /// Agrega una entrada en memoria, como un `CreateItem`.
    ///
    /// Con plazo: si un guardado tomara el candado del estado antes que el turno,
    /// mientras la prueba tiene el turno se quedaría con el estado para siempre, y
    /// sin plazo la prueba se colgaría en vez de fallar.
    async fn agregar(estado: &Arc<Mutex<KeyringState>>, ruta: &str, secret: &[u8]) {
        tokio::time::timeout(std::time::Duration::from_secs(10), estado.lock())
            .await
            .expect("el candado del estado quedó tomado por alguien que espera el turno")
            .items
            .insert(ruta.to_string(), entrada(secret));
    }

    /// Los secretos de la base del disco, abierta con `password`, ordenados.
    fn secretos_de_la_base(password: &str) -> Vec<Vec<u8>> {
        let crudo = std::fs::read(base_de_las_pruebas()).expect("la base tiene que existir");
        let db = crypto::decrypt_database(&crudo, password)
            .expect("la base tiene que abrir con esa contraseña");
        let mut secretos: Vec<Vec<u8>> = db.items.iter().map(|i| i.secret.clone()).collect();
        secretos.sort();
        secretos
    }

    /// `CollectionInterface::persist` no saca la foto ni escribe mientras otro
    /// tiene el turno, y cuando lo recibe fotografía la lista de ese momento.
    #[tokio::test]
    async fn guardar_la_coleccion_espera_el_turno_y_fotografia_lo_ultimo() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let (_desbloqueo, estado, demonio, _cliente) = llavero_abierto_sin_base().await;
        let coleccion = CollectionInterface {
            state: Arc::clone(&estado),
            conn: demonio.clone(),
            path: "/org/freedesktop/secrets/collection/login".into(),
            alias: "login".into(),
        };
        agregar(&estado, "/prueba/items/1", b"la primera").await;
        let antes = std::fs::read(base_de_las_pruebas()).ok();

        let turno = save_turn().lock().await;
        let guardado = coleccion.persist();
        tokio::pin!(guardado);
        assert!(
            !termina_sin_esperar(&mut guardado).await,
            "con el turno tomado por otro, el guardado de la colección no puede terminar"
        );
        assert_eq!(
            std::fs::read(base_de_las_pruebas()).ok(),
            antes,
            "con el turno tomado por otro, el guardado no puede tocar la base"
        );

        // Lo que entra mientras espera tiene que ir en su foto: todavía no la sacó.
        agregar(&estado, "/prueba/items/2", b"la segunda").await;
        drop(turno);
        tokio::time::timeout(std::time::Duration::from_secs(10), guardado)
            .await
            .expect("al soltar el turno, el guardado tiene que terminar")
            .expect("el guardado tiene que poder escribir");

        assert_eq!(
            secretos_de_la_base("la-de-la-prueba"),
            vec![b"la primera".to_vec(), b"la segunda".to_vec()],
            "la base tiene que tener lo que había al recibir el turno"
        );
        assert!(
            save_turn().try_lock().is_ok(),
            "al terminar, el turno queda libre"
        );
    }

    /// Lo mismo para `ItemInterface::persist_all`, el guardado de `SetSecret` y
    /// `Delete`.
    #[tokio::test]
    async fn guardar_un_item_espera_el_turno_y_fotografia_lo_ultimo() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let (_desbloqueo, estado, demonio, _cliente) = llavero_abierto_sin_base().await;
        let item = ItemInterface {
            state: Arc::clone(&estado),
            conn: demonio.clone(),
            path: "/prueba/items/1".into(),
        };
        agregar(&estado, "/prueba/items/1", b"la primera").await;
        let antes = std::fs::read(base_de_las_pruebas()).ok();

        let turno = save_turn().lock().await;
        let guardado = item.persist_all();
        tokio::pin!(guardado);
        assert!(
            !termina_sin_esperar(&mut guardado).await,
            "con el turno tomado por otro, el guardado del ítem no puede terminar"
        );
        assert_eq!(
            std::fs::read(base_de_las_pruebas()).ok(),
            antes,
            "con el turno tomado por otro, el guardado no puede tocar la base"
        );

        agregar(&estado, "/prueba/items/2", b"la segunda").await;
        drop(turno);
        tokio::time::timeout(std::time::Duration::from_secs(10), guardado)
            .await
            .expect("al soltar el turno, el guardado tiene que terminar")
            .expect("el guardado tiene que poder escribir");

        assert_eq!(
            secretos_de_la_base("la-de-la-prueba"),
            vec![b"la primera".to_vec(), b"la segunda".to_vec()],
            "la base tiene que tener lo que había al recibir el turno"
        );
        assert!(
            save_turn().try_lock().is_ok(),
            "al terminar, el turno queda libre"
        );
    }

    /// El secreto maestro del portal también se guarda con el turno: no se
    /// entrega, ni se escribe, hasta recibirlo.
    #[tokio::test]
    async fn el_secreto_del_portal_espera_el_turno_para_guardarse() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let (_desbloqueo, estado, _demonio, _cliente) = llavero_abierto_sin_base().await;
        agregar(&estado, "/prueba/items/1", b"la primera").await;
        let antes = std::fs::read(base_de_las_pruebas()).ok();

        let turno = save_turn().lock().await;
        let pedido = app_master_secret(&estado, "org.vasak.prueba.turno");
        tokio::pin!(pedido);
        assert!(
            !termina_sin_esperar(&mut pedido).await,
            "con el turno tomado por otro, el secreto del portal no puede guardarse"
        );
        assert_eq!(
            std::fs::read(base_de_las_pruebas()).ok(),
            antes,
            "con el turno tomado por otro, el secreto del portal no puede tocar la base"
        );

        agregar(&estado, "/prueba/items/2", b"la segunda").await;
        drop(turno);
        let secreto = tokio::time::timeout(std::time::Duration::from_secs(10), pedido)
            .await
            .expect("al soltar el turno, el pedido tiene que terminar")
            .expect("el secreto del portal se tiene que poder guardar");

        let guardados = secretos_de_la_base("la-de-la-prueba");
        assert_eq!(
            guardados.len(),
            3,
            "las dos entradas y el secreto del portal"
        );
        assert!(
            guardados.contains(&secreto),
            "el secreto entregado está en la base"
        );
        assert!(guardados.contains(&b"la segunda".to_vec()));
    }

    /// Prepara el re-cifrado de vasak-keyring#38: una base con la contraseña
    /// anterior y la del login rechazada. Devuelve el desbloqueo listo para que
    /// `aplicar("la-vieja")` abra la base y la re-cifre con «la-nueva».
    async fn base_por_migrar() -> (
        PamUnlockInterface,
        Arc<Mutex<KeyringState>>,
        zbus::Connection,
        zbus::Connection,
    ) {
        base_cifrada_con("la-vieja").await;
        let (desbloqueo, estado, demonio, cliente) = desbloqueo().await;
        assert!(!desbloqueo
            .aplicar_desde_el_login("la-nueva", true)
            .await
            .unwrap());
        assert!(rejected_login().is_some(), "hay una base por migrar");
        (desbloqueo, estado, demonio, cliente)
    }

    /// Deja correr a las tareas lanzadas unas cuantas vueltas del runtime.
    ///
    /// Con el turno de guardado tomado por la prueba, `aplicar` se queda esperándolo
    /// **antes** de publicar la base, así que no hay una señal de estado que
    /// anuncie que llegó ahí: lo que se puede afirmar es que, por muchas vueltas
    /// que se le den, no avanza ni escribe.
    async fn unas_vueltas() {
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    }

    /// El re-cifrado no escribe mientras un guardado tiene el turno: es lo que
    /// impide que ese guardado, con su foto de antes, escriba después encima de
    /// la base migrada.
    #[tokio::test]
    async fn el_re_cifrado_espera_el_turno_de_un_guardado_en_curso() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let (desbloqueo, _estado, _demonio, _cliente) = base_por_migrar().await;

        let turno = save_turn().lock().await;
        let migracion = tokio::spawn(async move { desbloqueo.aplicar("la-vieja").await });
        unas_vueltas().await;

        assert!(
            !migracion.is_finished(),
            "con el turno tomado por un guardado, el re-cifrado no puede terminar"
        );
        assert_eq!(
            secretos_de_la_base("la-vieja"),
            vec![b"el secreto de la persona".to_vec()],
            "con el turno tomado por un guardado, la base sigue con la contraseña anterior"
        );

        drop(turno);
        let abierto = tokio::time::timeout(std::time::Duration::from_secs(10), migracion)
            .await
            .expect("al soltar el turno, el re-cifrado tiene que terminar")
            .expect("la tarea del desbloqueo no puede entrar en pánico")
            .expect("la contraseña anterior abre la base");
        assert!(abierto);
        assert_eq!(
            secretos_de_la_base("la-nueva"),
            vec![b"el secreto de la persona".to_vec()],
            "después, la base abre con la del inicio de sesión y conserva lo que tenía"
        );
    }

    /// El re-cifrado y los guardados de la colección que vienen después no se
    /// traban entre sí, y la base termina con la contraseña del login y con todo:
    /// lo que había y lo que agregó el guardado.
    ///
    /// Con el turno tomado desde antes de publicar, ningún guardado puede
    /// colarse: antes de que `aplicar` publique, las escrituras están bloqueadas.
    /// El guardado llega por eso después, y tiene que encontrar el turno libre
    /// —sin que el re-cifrado haya dejado un candado tomado— y la maestra de ahora.
    #[tokio::test]
    async fn el_re_cifrado_y_un_guardado_a_la_vez_no_se_traban() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let (desbloqueo, estado, demonio, _cliente) = base_por_migrar().await;
        let coleccion = CollectionInterface {
            state: Arc::clone(&estado),
            conn: demonio.clone(),
            path: "/org/freedesktop/secrets/collection/login".into(),
            alias: "login".into(),
        };
        let plazo = std::time::Duration::from_secs(10);

        let turno = save_turn().lock().await;
        let migracion = tokio::spawn(async move { desbloqueo.aplicar("la-vieja").await });
        unas_vueltas().await;
        assert!(!migracion.is_finished());
        assert_eq!(
            secretos_de_la_base("la-vieja"),
            vec![b"el secreto de la persona".to_vec()],
            "con el turno tomado, el re-cifrado no escribe"
        );

        drop(turno);
        let abierto = tokio::time::timeout(plazo, migracion)
            .await
            .expect("el re-cifrado se trabó")
            .unwrap()
            .expect("la contraseña anterior abre la base");
        assert!(abierto);

        // Lo que agregaría una aplicación con el llavero ya abierto.
        agregar(&estado, "/prueba/items/nueva", b"la de la aplicacion").await;
        tokio::time::timeout(plazo, coleccion.persist())
            .await
            .expect("el guardado se trabó contra el re-cifrado")
            .expect("el guardado de la colección tiene que poder escribir");

        assert_eq!(
            secretos_de_la_base("la-nueva"),
            vec![
                b"el secreto de la persona".to_vec(),
                b"la de la aplicacion".to_vec(),
            ],
            "la base abre con la del inicio de sesión y no pierde ninguna entrada"
        );
        assert!(
            save_turn().try_lock().is_ok(),
            "al terminar, el turno queda libre"
        );
    }

    /// F1: entre abrir la base con la maestra de la sal vieja y re-cifrarla, no se
    /// puede colar ninguna escritura. Un guardado externo en esa ventana escribiría
    /// la base con la maestra vieja y, en el mismo `write_to`, sellaría la marca
    /// con el `machine-id` de ahora; si el demonio muriera ahí, quedaría una base
    /// de la sal vieja con una marca que dice la de ahora y la recuperación se
    /// perdería para siempre (vasak-keyring#38).
    ///
    /// Con el turno de guardado tomado, la recuperación no publica ni escribe nada:
    /// ni la base ni la marca se mueven, y la maestra vieja no llega a la memoria.
    /// Al soltarlo, re-cifra con la de ahora y recién entonces sella la marca.
    #[tokio::test]
    async fn la_recuperacion_espera_el_turno_antes_de_publicar_y_no_sella_la_marca_antes() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let (desbloqueo, estado, _demonio, _cliente) = base_por_migrar().await;
        marca_a_mano(MACHINE_ID_VIEJO);
        let original = std::fs::read(base_de_las_pruebas()).unwrap();

        let turno = save_turn().lock().await;
        let migracion = tokio::spawn(async move { desbloqueo.aplicar("la-vieja").await });
        unas_vueltas().await;

        assert!(!migracion.is_finished(), "espera el turno de guardado");
        assert!(
            estado.lock().await.items.is_empty(),
            "sin el turno no se publica: la colección abierta con la maestra de la sal \
             vieja no llega a estar a la vista de un guardado externo"
        );
        assert_eq!(
            rejected_login().as_deref().map(String::as_str),
            Some("la-nueva"),
            "la maestra del login sigue esperando"
        );
        assert_eq!(
            std::fs::read(base_de_las_pruebas()).unwrap(),
            original,
            "la base no se tocó"
        );
        assert_eq!(
            marca_en_disco().as_deref(),
            Some(MACHINE_ID_VIEJO),
            "la marca sigue diciendo el machine-id viejo mientras la base es de la sal vieja"
        );

        drop(turno);
        let abierto = tokio::time::timeout(std::time::Duration::from_secs(10), migracion)
            .await
            .expect("al soltar el turno, la recuperación tiene que terminar")
            .unwrap()
            .expect("la contraseña anterior abre la base");
        assert!(abierto);
        assert_eq!(
            secretos_de_la_base("la-nueva"),
            vec![b"el secreto de la persona".to_vec()]
        );
        assert_eq!(
            marca_en_disco(),
            Some(machine_id_de_ahora()),
            "re-cifrada con la de ahora, recién ahora la marca es la de ahora"
        );
        assert_eq!(mismatched_machine_id(), "");
    }

    // ── Una puerta por esquema (#55) ──
    //
    // `PROTECTED_SCHEMAS` es una tabla esquema -> puerta. Lo que se prueba acá es
    // lo que ese cambio promete: quien pasa la puerta de un esquema no toca los
    // ítems de otro. Hace falta un bus falso con **un dueño por nombre**: con
    // uno solo para todos los nombres, el asistente pasaría también por la puerta
    // del sincronizador y los casos cruzados no probarían nada.
    //
    // Los tres que llaman comparten pid y ejecutable (el de este proceso, que es
    // el único que una prueba puede hacer pasar por el binario de producción), así
    // que lo que los distingue es el nombre de bus que tienen tomado.

    /// La conexión del asistente en el bus de la sesión.
    const DEL_ASISTENTE: &str = ":1.77";
    /// La clave S/MIME, como segundo ítem de la puerta del sincronizador.
    const ITEM_SMIME_CRUZADO: &str = "/org/freedesktop/secrets/collection/login/items/10";
    /// La clave del proveedor del asistente.
    const ITEM_DEL_ASISTENTE: &str = "/org/freedesktop/secrets/collection/login/items/11";
    const EMISORES: [&str; 3] = [DEL_SINCRONIZADOR, DEL_ASISTENTE, DE_UN_IMPOSTOR];
    /// Almacén (sync), S/MIME (sync), asistente y uno común.
    const ITEMS_CRUZADOS: [&str; 4] = [ITEM, ITEM_SMIME_CRUZADO, ITEM_DEL_ASISTENTE, ITEM_COMUN];

    fn entrada_asistente(secret: &[u8]) -> ItemInfo {
        ItemInfo {
            attributes: HashMap::from([(
                ATRIBUTO_ESQUEMA.to_string(),
                ASSISTANT_SCHEMA.to_string(),
            )]),
            ..entrada(secret)
        }
    }

    /// Si `emisor` puede tocar `item`: cada uno, lo de su puerta y lo común.
    fn puede_tocar(emisor: &str, item: &str) -> bool {
        match item {
            ITEM_COMUN => true,
            ITEM | ITEM_SMIME_CRUZADO => emisor == DEL_SINCRONIZADOR,
            ITEM_DEL_ASISTENTE => emisor == DEL_ASISTENTE,
            otro => panic!("la prueba no conoce el ítem {otro}"),
        }
    }

    /// El llavero con las dos puertas y una mezcla de ítems, sin el secreto del
    /// portal (que le pone a la colección su propia puerta, la de nadie).
    async fn con_dos_puertas(esperado_sync: &str, esperado_asistente: &str) -> Almacen {
        con_dos_puertas_y_pid(esperado_sync, esperado_asistente, Some(std::process::id())).await
    }

    async fn con_dos_puertas_y_pid(
        esperado_sync: &str,
        esperado_asistente: &str,
        pid: Option<u32>,
    ) -> Almacen {
        let bus = BusFalso::con_duenios(
            &[
                (ACCOUNTS_SYNC_BUS_NAME, DEL_SINCRONIZADOR),
                (ASSISTANT_GUARD.bus_name, DEL_ASISTENTE),
            ],
            pid,
        );
        let (demonio, cliente, preguntados, estado) =
            llavero_con_item_protegido_y_bus(Some(bus), esperado_sync).await;
        {
            let mut s = estado.lock().await;
            s.executable_overrides
                .insert(ASSISTANT_GUARD.executable, esperado_asistente.to_owned());
            s.items.remove(ITEM_DEL_PORTAL);
            let col = s
                .collections
                .get_mut(COLECCION_DEL_LOGIN)
                .expect("colección");
            col.items.retain(|p| p != ITEM_DEL_PORTAL);
            col.items.push(ITEM_SMIME_CRUZADO.to_string());
            col.items.push(ITEM_DEL_ASISTENTE.to_string());
            s.items.insert(
                ITEM_SMIME_CRUZADO.to_string(),
                ItemInfo {
                    label: "la clave smime".into(),
                    ..entrada_smime(b"la clave privada smime")
                },
            );
            s.items.insert(
                ITEM_DEL_ASISTENTE.to_string(),
                ItemInfo {
                    label: "la clave del proveedor".into(),
                    ..entrada_asistente(b"la clave del proveedor")
                },
            );
        }
        for ruta in [ITEM_SMIME_CRUZADO, ITEM_DEL_ASISTENTE] {
            demonio
                .object_server()
                .at(
                    ruta,
                    ItemInterface {
                        state: Arc::clone(&estado),
                        conn: demonio.clone(),
                        path: ruta.to_string(),
                    },
                )
                .await
                .expect("no se pudo publicar el ítem");
        }
        Almacen {
            demonio,
            cliente,
            preguntados,
            esperado: esperado_sync.to_owned(),
            estado,
        }
    }

    /// El caso normal de las pruebas de abajo: este proceso hace de los dos
    /// binarios.
    async fn con_las_dos_puertas_abiertas() -> Almacen {
        let propio = ejecutable_propio();
        con_dos_puertas(&propio, &propio).await
    }

    fn rutas_ordenadas(rutas: Vec<OwnedObjectPath>) -> Vec<String> {
        let mut rutas: Vec<String> = rutas.iter().map(|r| r.to_string()).collect();
        rutas.sort();
        rutas
    }

    fn esperadas_para(emisor: &str) -> Vec<String> {
        let mut esperadas: Vec<String> = ITEMS_CRUZADOS
            .iter()
            .filter(|i| puede_tocar(emisor, i))
            .map(|i| i.to_string())
            .collect();
        esperadas.sort();
        esperadas
    }

    // ── La regla, sin bus ──

    /// La tabla da una puerta propia al asistente y no la mezcla con la del
    /// sincronizador: es lo que el cambio agrega.
    #[test]
    fn el_esquema_del_asistente_tiene_su_propia_puerta() {
        assert_eq!(item_guard(&entrada_asistente(b"x")), Some(ASSISTANT_GUARD));
        assert_eq!(
            item_guard(&entrada_protegida(b"x")),
            Some(ACCOUNTS_SYNC_GUARD)
        );
        assert_eq!(item_guard(&entrada_smime(b"x")), Some(ACCOUNTS_SYNC_GUARD));
        assert_eq!(ASSISTANT_GUARD.executable, "/usr/bin/vasak-assistant");
        assert_eq!(ASSISTANT_GUARD.bus_name, "ar.net.vasak.os.Assistant");
        assert_ne!(ASSISTANT_GUARD, ACCOUNTS_SYNC_GUARD);
    }

    /// Un ítem del asistente sólo lo entrega su puerta: ni nadie, ni la del
    /// sincronizador.
    #[test]
    fn un_item_del_asistente_solo_se_le_entrega_al_asistente() {
        let item = entrada_asistente(b"la clave del proveedor");
        assert!(!access_allowed(&item, &[]));
        assert!(
            !access_allowed(&item, &[ACCOUNTS_SYNC_GUARD]),
            "pasar la puerta del sincronizador no abre la del asistente"
        );
        assert!(access_allowed(&item, &[ASSISTANT_GUARD]));
        assert!(access_allowed(
            &item,
            &[ACCOUNTS_SYNC_GUARD, ASSISTANT_GUARD]
        ));
    }

    /// El otro sentido: la puerta del asistente no abre ni el almacén ni S/MIME.
    #[test]
    fn el_asistente_no_lee_el_almacen_ni_la_clave_smime() {
        for item in [entrada_protegida(b"almacen"), entrada_smime(b"smime")] {
            assert!(
                !access_allowed(&item, &[ASSISTANT_GUARD]),
                "{:?} no es del asistente",
                item.attributes
            );
            assert!(access_allowed(&item, &[ACCOUNTS_SYNC_GUARD]));
        }
    }

    /// Igualdad exacta, también para el esquema nuevo: un prefijo, una variante
    /// o un esquema vecino no son el protegido.
    #[test]
    fn un_esquema_que_solo_se_parece_al_del_asistente_no_queda_protegido() {
        let parecidos = [
            "ar.net.vasak.os.Assistant2",
            "ar.net.vasak.os.AssistantX",
            "ar.net.vasak.os.Assistant ",
            "ar.net.vasak.os.assistant",
            "ar.net.vasak.os.Assistan",
            "ar.net.vasak.os.Assistant.Backup",
            "ar.net.vasak.os",
            "ar.net.vasak.os.Assistant ar.net.vasak.os.AccountsStore",
            "",
        ];
        for esquema in parecidos {
            let atributos = HashMap::from([(ATRIBUTO_ESQUEMA.to_string(), esquema.to_string())]);
            assert_eq!(attributes_guard(&atributos), None, "`{esquema}`");
            let item = ItemInfo {
                attributes: atributos,
                ..entrada(b"secreto")
            };
            assert!(
                access_allowed(&item, &[]),
                "`{esquema}` no puede quedar bloqueado"
            );
        }
    }

    /// El esquema en otro atributo no cuenta: sólo `xdg:schema` decide.
    #[test]
    fn el_nombre_del_esquema_en_otro_atributo_no_protege() {
        let atributos = HashMap::from([("schema".to_string(), ASSISTANT_SCHEMA.to_string())]);
        assert_eq!(attributes_guard(&atributos), None);
    }

    // ── Lectura, con el bus ──

    /// `GetSecret` sobre cada ítem, desde cada uno de los que llaman: cada puerta
    /// abre lo suyo y lo común, y nada más.
    #[tokio::test]
    async fn get_secret_respeta_la_puerta_de_cada_esquema() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen = con_las_dos_puertas_abiertas().await;

        for emisor in EMISORES {
            for item in ITEMS_CRUZADOS {
                let resultado = almacen.pedir_secreto_de(item, Some(emisor)).await;
                if puede_tocar(emisor, item) {
                    resultado.unwrap_or_else(|e| panic!("{emisor} lee {item}: {e}"));
                } else {
                    let error = resultado.expect_err(&format!("{emisor} no lee {item}"));
                    assert_eq!(
                        nombre_del_error(&error),
                        "org.freedesktop.DBus.Error.AccessDenied",
                        "GetSecret de {emisor} sobre {item}"
                    );
                }
            }
        }
    }

    /// Lo que entrega el asistente es la clave de verdad.
    #[tokio::test]
    async fn el_asistente_recibe_su_clave_por_dbus() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen = con_las_dos_puertas_abiertas().await;

        let respuesta = almacen
            .pedir_secreto_de(ITEM_DEL_ASISTENTE, Some(DEL_ASISTENTE))
            .await
            .expect("el asistente lee su clave");
        let (secreto,): (SecretStruct,) = respuesta.body().deserialize().expect("GetSecret");
        assert_eq!(secreto.value, b"la clave del proveedor");
    }

    /// La puerta que se consulta es la del esquema del ítem, por su nombre de
    /// bus: una errata en la tabla abre la del vecino.
    #[tokio::test]
    async fn cada_item_pregunta_al_bus_por_el_nombre_de_su_puerta() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen = con_las_dos_puertas_abiertas().await;

        almacen
            .pedir_secreto_de(ITEM_DEL_ASISTENTE, Some(DEL_ASISTENTE))
            .await
            .expect("el asistente lee su clave");
        let preguntados = almacen.preguntados().await;
        assert!(
            !preguntados.is_empty() && preguntados.iter().all(|n| n == "ar.net.vasak.os.Assistant"),
            "preguntó por {preguntados:?}"
        );

        almacen.preguntados.lock().await.clear();
        almacen
            .pedir_secreto_de(ITEM_SMIME_CRUZADO, Some(DEL_SINCRONIZADOR))
            .await
            .expect("el sincronizador lee la clave S/MIME");
        let preguntados = almacen.preguntados().await;
        assert!(
            !preguntados.is_empty() && preguntados.iter().all(|n| n == ACCOUNTS_SYNC_BUS_NAME),
            "preguntó por {preguntados:?}"
        );
    }

    /// `SearchItems` de la colección y del servicio filtra ítem por ítem.
    #[tokio::test]
    async fn search_items_filtra_por_la_puerta_de_cada_esquema() {
        let almacen = con_las_dos_puertas_abiertas().await;
        let todos: HashMap<String, String> = HashMap::new();

        for emisor in EMISORES {
            let respuesta = almacen
                .llamar_como(
                    emisor,
                    COLECCION_DEL_LOGIN,
                    IFACE_COLECCION,
                    "SearchItems",
                    &(&todos,),
                )
                .await
                .expect("Collection.SearchItems");
            let rutas: Vec<OwnedObjectPath> = respuesta.body().deserialize().expect("rutas");
            assert_eq!(
                rutas_ordenadas(rutas),
                esperadas_para(emisor),
                "Collection.SearchItems de {emisor}"
            );

            let respuesta = almacen
                .llamar_como(emisor, SERVICIO, IFACE_SERVICIO, "SearchItems", &(&todos,))
                .await
                .expect("Service.SearchItems");
            let (abiertos, cerrados): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) =
                respuesta.body().deserialize().expect("rutas");
            let todas = abiertos.into_iter().chain(cerrados).collect();
            assert_eq!(
                rutas_ordenadas(todas),
                esperadas_para(emisor),
                "Service.SearchItems de {emisor}"
            );
        }
    }

    /// Buscar por el esquema ajeno no lo encuentra, y por el propio sí.
    #[tokio::test]
    async fn buscar_por_el_esquema_ajeno_no_encuentra_nada() {
        let almacen = con_las_dos_puertas_abiertas().await;

        for (emisor, esquema, item) in [
            (DEL_SINCRONIZADOR, ASSISTANT_SCHEMA, ITEM_DEL_ASISTENTE),
            (DEL_ASISTENTE, ACCOUNTS_STORE_SCHEMA, ITEM),
            (DEL_ASISTENTE, SMIME_SCHEMA, ITEM_SMIME_CRUZADO),
        ] {
            let buscado: HashMap<String, String> =
                HashMap::from([(ATRIBUTO_ESQUEMA.to_string(), esquema.to_string())]);
            let respuesta = almacen
                .llamar_como(
                    emisor,
                    COLECCION_DEL_LOGIN,
                    IFACE_COLECCION,
                    "SearchItems",
                    &(&buscado,),
                )
                .await
                .expect("Collection.SearchItems");
            let rutas: Vec<OwnedObjectPath> = respuesta.body().deserialize().expect("rutas");
            assert!(
                rutas.iter().all(|r| r.as_str() != item),
                "{emisor} no encuentra {item} buscando `{esquema}`"
            );
        }

        let buscado: HashMap<String, String> =
            HashMap::from([(ATRIBUTO_ESQUEMA.to_string(), ASSISTANT_SCHEMA.to_string())]);
        let respuesta = almacen
            .llamar_como(
                DEL_ASISTENTE,
                COLECCION_DEL_LOGIN,
                IFACE_COLECCION,
                "SearchItems",
                &(&buscado,),
            )
            .await
            .expect("Collection.SearchItems");
        let rutas: Vec<OwnedObjectPath> = respuesta.body().deserialize().expect("rutas");
        assert_eq!(rutas_ordenadas(rutas), vec![ITEM_DEL_ASISTENTE.to_string()]);
    }

    /// `GetSecrets` devuelve la parte que cada uno puede leer de una lista mixta.
    #[tokio::test]
    async fn get_secrets_devuelve_solo_lo_de_la_puerta_de_cada_uno() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen = con_las_dos_puertas_abiertas().await;
        let sesion = OwnedObjectPath::try_from(SESION).expect("la sesión de la prueba");
        let pedidos: Vec<OwnedObjectPath> = ITEMS_CRUZADOS
            .iter()
            .map(|i| OwnedObjectPath::try_from(*i).expect("ruta"))
            .collect();

        for emisor in EMISORES {
            let respuesta = almacen
                .llamar_como(
                    emisor,
                    SERVICIO,
                    IFACE_SERVICIO,
                    "GetSecrets",
                    &(&pedidos, &sesion),
                )
                .await
                .expect("GetSecrets devuelve la parte que se puede leer");
            let mapa: HashMap<OwnedObjectPath, SecretStruct> =
                respuesta.body().deserialize().expect("GetSecrets");
            assert_eq!(
                rutas_ordenadas(mapa.keys().cloned().collect()),
                esperadas_para(emisor),
                "GetSecrets de {emisor}"
            );
        }
    }

    /// Describir un ítem (`Attributes`, `Label`, `GetAll`) también es de su puerta.
    #[tokio::test]
    async fn describir_un_item_es_de_su_puerta() {
        let almacen = con_las_dos_puertas_abiertas().await;

        for emisor in EMISORES {
            for item in ITEMS_CRUZADOS {
                for propiedad in ["Attributes", "Label"] {
                    let resultado = almacen
                        .llamar_como(
                            emisor,
                            item,
                            IFACE_PROPIEDADES,
                            "Get",
                            &(IFACE_ITEM, propiedad),
                        )
                        .await;
                    if puede_tocar(emisor, item) {
                        resultado.unwrap_or_else(|e| panic!("{emisor} describe {item}: {e}"));
                    } else {
                        let error = resultado.expect_err(&format!("{emisor} no describe {item}"));
                        assert_eq!(
                            nombre_del_error(&error),
                            "org.freedesktop.DBus.Error.AccessDenied",
                            "{propiedad} de {item} para {emisor}"
                        );
                    }
                }

                let respuesta = almacen
                    .llamar_como(emisor, item, IFACE_PROPIEDADES, "GetAll", &(IFACE_ITEM,))
                    .await
                    .expect("GetAll");
                let todas: HashMap<String, OwnedValue> =
                    respuesta.body().deserialize().expect("GetAll");
                assert_eq!(
                    todas.contains_key("Attributes"),
                    puede_tocar(emisor, item),
                    "GetAll de {item} para {emisor}"
                );
            }
        }
    }

    // ── Escritura, con el bus ──

    /// Crear un ítem con el esquema de una puerta es de esa puerta, y sólo de
    /// ella. Con la sesión cerrada: quien pasa recibe `IsLocked` y no escribe
    /// nada; quien no, `AccessDenied`.
    #[tokio::test]
    async fn create_item_con_un_esquema_protegido_es_solo_de_su_puerta() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _cerrada = sesion_cerrada();
        let almacen = con_las_dos_puertas_abiertas().await;

        let dueno_de = |esquema: &str| match esquema {
            ASSISTANT_SCHEMA => DEL_ASISTENTE,
            _ => DEL_SINCRONIZADOR,
        };
        for esquema in [
            ACCOUNTS_STORE_SCHEMA,
            SMIME_SCHEMA,
            PGP_SCHEMA,
            ASSISTANT_SCHEMA,
        ] {
            for emisor in EMISORES {
                for replace in [true, false] {
                    let error = almacen
                        .llamar_como(
                            emisor,
                            COLECCION_DEL_LOGIN,
                            IFACE_COLECCION,
                            "CreateItem",
                            &(
                                propiedades_con_esquema(Some(esquema)),
                                secreto("elegida por quien llama"),
                                replace,
                            ),
                        )
                        .await
                        .expect_err("con la sesión cerrada no se escribe");
                    let espera = if emisor == dueno_de(esquema) {
                        "org.freedesktop.Secret.Error.IsLocked"
                    } else {
                        "org.freedesktop.DBus.Error.AccessDenied"
                    };
                    assert_eq!(
                        nombre_del_error(&error),
                        espera,
                        "CreateItem `{esquema}` de {emisor} con replace={replace}"
                    );
                }
            }
        }
    }

    /// Un esquema que sólo se parece al del asistente se crea sin pasar por
    /// ninguna puerta, y ni se le pregunta al bus.
    #[tokio::test]
    async fn crear_con_un_esquema_parecido_al_del_asistente_no_pasa_por_la_puerta() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _cerrada = sesion_cerrada();
        let almacen = con_las_dos_puertas_abiertas().await;

        for esquema in [
            "ar.net.vasak.os.Assistant2",
            "ar.net.vasak.os.Assistant.Backup",
        ] {
            let error = almacen
                .llamar_como(
                    DE_UN_IMPOSTOR,
                    COLECCION_DEL_LOGIN,
                    IFACE_COLECCION,
                    "CreateItem",
                    &(
                        propiedades_con_esquema(Some(esquema)),
                        secreto("lo que sea"),
                        true,
                    ),
                )
                .await
                .expect_err("con la sesión cerrada no se escribe");
            assert_eq!(
                nombre_del_error(&error),
                "org.freedesktop.Secret.Error.IsLocked",
                "`{esquema}`"
            );
        }
        assert!(almacen.preguntados().await.is_empty());
    }

    /// `SetSecret` sobre cada ítem, desde cada uno.
    #[tokio::test]
    async fn set_secret_respeta_la_puerta_de_cada_esquema() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _cerrada = sesion_cerrada();
        let almacen = con_las_dos_puertas_abiertas().await;

        for emisor in EMISORES {
            for item in ITEMS_CRUZADOS {
                let error = almacen
                    .llamar_como(emisor, item, IFACE_ITEM, "SetSecret", &(secreto("otra"),))
                    .await
                    .expect_err("con la sesión cerrada no se escribe");
                let espera = if puede_tocar(emisor, item) {
                    "org.freedesktop.Secret.Error.IsLocked"
                } else {
                    "org.freedesktop.DBus.Error.AccessDenied"
                };
                assert_eq!(
                    nombre_del_error(&error),
                    espera,
                    "SetSecret de {emisor} sobre {item}"
                );
            }
        }
    }

    /// `Item.Delete`: los cruzados se niegan y el ítem sigue ahí.
    #[tokio::test]
    async fn item_delete_no_cruza_de_un_esquema_a_otro() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        la_base_es_la_de_las_pruebas();
        let almacen = con_las_dos_puertas_abiertas().await;

        for emisor in EMISORES {
            for item in [ITEM, ITEM_SMIME_CRUZADO, ITEM_DEL_ASISTENTE] {
                if puede_tocar(emisor, item) {
                    continue;
                }
                let error = almacen
                    .llamar_como(emisor, item, IFACE_ITEM, "Delete", &())
                    .await
                    .expect_err("no se borra lo de otra puerta");
                assert_eq!(
                    nombre_del_error(&error),
                    "org.freedesktop.DBus.Error.AccessDenied",
                    "Delete de {emisor} sobre {item}"
                );
            }
        }
        assert_eq!(
            almacen.estado.lock().await.items.len(),
            4,
            "ningún ítem se borró"
        );
    }

    /// Y el dueño sí borra lo suyo, sin llevarse lo del vecino.
    #[tokio::test]
    async fn el_asistente_borra_su_clave_y_nada_mas() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        la_base_es_la_de_las_pruebas();
        let almacen = con_las_dos_puertas_abiertas().await;

        almacen
            .llamar_como(DEL_ASISTENTE, ITEM_DEL_ASISTENTE, IFACE_ITEM, "Delete", &())
            .await
            .expect("el asistente borra su clave");

        let estado = almacen.estado.lock().await;
        assert!(!estado.items.contains_key(ITEM_DEL_ASISTENTE));
        assert_eq!(estado.items.len(), 3, "los otros tres siguen");
    }

    /// `Collection.Delete` con una mezcla: nadie tiene todas las puertas, así que
    /// ninguno la borra y no se pierde un solo ítem.
    #[tokio::test]
    async fn una_coleccion_con_items_de_dos_puertas_no_la_borra_ninguna() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        la_base_es_la_de_las_pruebas();
        let almacen = con_las_dos_puertas_abiertas().await;

        for emisor in EMISORES {
            let error = almacen
                .llamar_como(emisor, COLECCION_DEL_LOGIN, IFACE_COLECCION, "Delete", &())
                .await
                .expect_err("ninguno pasa las dos puertas");
            assert_eq!(
                nombre_del_error(&error),
                "org.freedesktop.DBus.Error.AccessDenied",
                "Collection.Delete de {emisor}"
            );
        }
        let estado = almacen.estado.lock().await;
        assert!(estado.collections.contains_key(COLECCION_DEL_LOGIN));
        assert_eq!(estado.items.len(), 4);
    }

    /// Con sólo ítems de una puerta, la borra esa puerta y no la otra.
    #[tokio::test]
    async fn una_coleccion_con_items_de_una_sola_puerta_la_borra_esa_puerta() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        la_base_es_la_de_las_pruebas();

        // Sólo ítems del asistente (y el común).
        let almacen = con_las_dos_puertas_abiertas().await;
        {
            let mut s = almacen.estado.lock().await;
            for ruta in [ITEM, ITEM_SMIME_CRUZADO] {
                s.items.remove(ruta);
                s.collections
                    .get_mut(COLECCION_DEL_LOGIN)
                    .expect("colección")
                    .items
                    .retain(|p| p != ruta);
            }
        }
        for emisor in [DEL_SINCRONIZADOR, DE_UN_IMPOSTOR] {
            let error = almacen
                .llamar_como(emisor, COLECCION_DEL_LOGIN, IFACE_COLECCION, "Delete", &())
                .await
                .expect_err("la colección guarda la clave del asistente");
            assert_eq!(
                nombre_del_error(&error),
                "org.freedesktop.DBus.Error.AccessDenied",
                "Collection.Delete de {emisor}"
            );
        }
        assert!(almacen
            .estado
            .lock()
            .await
            .collections
            .contains_key(COLECCION_DEL_LOGIN));
        almacen
            .llamar_como(
                DEL_ASISTENTE,
                COLECCION_DEL_LOGIN,
                IFACE_COLECCION,
                "Delete",
                &(),
            )
            .await
            .expect("el asistente borra la colección que sólo guarda lo suyo");
        assert!(!almacen
            .estado
            .lock()
            .await
            .collections
            .contains_key(COLECCION_DEL_LOGIN));

        // Sólo ítems del sincronizador (y el común): el asistente no la borra.
        let almacen = con_las_dos_puertas_abiertas().await;
        {
            let mut s = almacen.estado.lock().await;
            s.items.remove(ITEM_DEL_ASISTENTE);
            s.collections
                .get_mut(COLECCION_DEL_LOGIN)
                .expect("colección")
                .items
                .retain(|p| p != ITEM_DEL_ASISTENTE);
        }
        for emisor in [DEL_ASISTENTE, DE_UN_IMPOSTOR] {
            let error = almacen
                .llamar_como(emisor, COLECCION_DEL_LOGIN, IFACE_COLECCION, "Delete", &())
                .await
                .expect_err("la colección guarda la clave del almacén");
            assert_eq!(
                nombre_del_error(&error),
                "org.freedesktop.DBus.Error.AccessDenied",
                "Collection.Delete de {emisor}"
            );
        }
        almacen
            .llamar_como(
                DEL_SINCRONIZADOR,
                COLECCION_DEL_LOGIN,
                IFACE_COLECCION,
                "Delete",
                &(),
            )
            .await
            .expect("el sincronizador borra la colección que sólo guarda lo suyo");
    }

    // ── El ejecutable, con el bus ──

    /// Tener el nombre del asistente y ejecutar otra cosa no alcanza.
    #[tokio::test]
    async fn el_duenio_del_nombre_del_asistente_con_otro_ejecutable_se_niega() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen = con_dos_puertas(&ejecutable_propio(), "/usr/bin/vasak-assistant-falso").await;

        let error = almacen
            .pedir_secreto_de(ITEM_DEL_ASISTENTE, Some(DEL_ASISTENTE))
            .await
            .expect_err("el ejecutable no es el del asistente");
        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        // La puerta del sincronizador no se rompió por eso.
        almacen
            .pedir_secreto_de(ITEM, Some(DEL_SINCRONIZADOR))
            .await
            .expect("el sincronizador sigue entrando");
    }

    /// Y al revés: el ejecutable del asistente no abre la puerta del sincronizador.
    #[tokio::test]
    async fn el_duenio_del_nombre_del_sincronizador_con_otro_ejecutable_se_niega() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let almacen =
            con_dos_puertas("/usr/bin/vasak-accounts-sync-falso", &ejecutable_propio()).await;

        let error = almacen
            .pedir_secreto_de(ITEM, Some(DEL_SINCRONIZADOR))
            .await
            .expect_err("el ejecutable no es el del sincronizador");
        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        almacen
            .pedir_secreto_de(ITEM_DEL_ASISTENTE, Some(DEL_ASISTENTE))
            .await
            .expect("el asistente sigue entrando");
    }

    /// Un ejecutable que no se puede leer es un no, para las dos puertas; lo
    /// común sigue entregándose.
    #[tokio::test]
    async fn con_el_ejecutable_ilegible_no_entra_nadie_a_lo_protegido() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        let propio = ejecutable_propio();
        let almacen = con_dos_puertas_y_pid(&propio, &propio, Some(pid_inexistente())).await;

        for emisor in EMISORES {
            for item in ITEMS_CRUZADOS {
                let resultado = almacen.pedir_secreto_de(item, Some(emisor)).await;
                if item == ITEM_COMUN {
                    resultado.unwrap_or_else(|e| panic!("{emisor} lee la común: {e}"));
                } else {
                    let error = resultado.expect_err(&format!("{emisor} no lee {item}"));
                    assert_eq!(
                        nombre_del_error(&error),
                        "org.freedesktop.DBus.Error.AccessDenied",
                        "GetSecret de {emisor} sobre {item}"
                    );
                }
            }
        }
    }

    // ── Re-cifrar al cambiar la contraseña de la cuenta (#38) ──
    //
    // `rekey_en` recibe la ruta, así que estas pruebas no tocan la base de
    // `keyring_path()` y cada una trabaja en su propio directorio. Lo que sí es
    // del proceso entero es la maestra en memoria: van en fila con
    // [`estado_de_la_sesion`] y [`sesion`] la deja como estaba al terminar.

    /// Lo que hay cifrado en `raw` con `password`, o `None` si no abre.
    fn abrir(raw: &[u8], password: &str) -> Option<crypto::KeyringDatabase> {
        crypto::decrypt_database(raw, password).ok()
    }

    #[tokio::test]
    async fn al_cambiar_la_contrasena_la_base_abre_con_la_nueva_y_ya_no_con_la_vieja() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _cerrada = sesion_cerrada();
        let dir = DirDePrueba::nuevo("rekey-feliz");
        let ruta = dir.ruta().join("keyring.db");
        base_con_una_entrada(&ruta, "la-vieja").await;

        let resultado = rekey_en(&ruta, "la-vieja", "la-nueva").await;

        assert!(matches!(resultado, RekeyResultado::Hecho));
        let raw = std::fs::read(&ruta).expect("la base tiene que seguir en el disco");
        assert!(
            abrir(&raw, "la-vieja").is_none(),
            "después del cambio la contraseña anterior no tiene que abrir la base"
        );
        let db = abrir(&raw, "la-nueva").expect("la base tiene que abrir con la contraseña nueva");
        assert_eq!(
            db.items.len(),
            1,
            "no se pierde ni se duplica ninguna entrada"
        );
        assert_eq!(db.items[0].label, "la que estaba");
        assert_eq!(db.items[0].secret, b"el secreto de la persona");
        assert_eq!(
            db.items[0].attributes.get("app").map(String::as_str),
            Some("de-prueba")
        );
    }

    #[tokio::test]
    async fn el_rekey_deja_la_base_en_0600_y_sin_temporales() {
        // La base es la única copia de todos los secretos: re-cifrarla no puede
        // dejarla legible por otros ni un `.tmp` con el cifrado nuevo al lado.
        let _sesion = estado_de_la_sesion().lock().await;
        let _cerrada = sesion_cerrada();
        let dir = DirDePrueba::nuevo("rekey-modo");
        let ruta = dir.ruta().join("keyring.db");
        base_con_una_entrada(&ruta, "la-vieja").await;
        std::fs::set_permissions(&ruta, PermissionsExt::from_mode(0o644)).unwrap();

        let resultado = rekey_en(&ruta, "la-vieja", "la-nueva").await;

        assert!(matches!(resultado, RekeyResultado::Hecho));
        let modo = std::fs::metadata(&ruta).unwrap().permissions().mode() & 0o777;
        assert_eq!(modo, 0o600, "la base re-cifrada tiene que quedar en 0600");
        let sobrantes: Vec<_> = std::fs::read_dir(dir.ruta())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .filter(|n| n != "keyring.db")
            .collect();
        assert!(
            sobrantes.is_empty(),
            "quedaron archivos de más: {sobrantes:?}"
        );
    }

    #[tokio::test]
    async fn si_la_vieja_no_abre_la_base_el_archivo_no_se_toca() {
        // La regla no destructiva, que es lo central de este arreglo: una base
        // cifrada con una contraseña aún más vieja no se puede abrir, y la única
        // forma de no perderla es no escribir nada. Se compara el disco entero,
        // byte a byte, y no sólo que «siga abriendo»: un re-cifrado con la
        // nueva la dejaría ilegible con la contraseña que sí sirve.
        let _sesion = estado_de_la_sesion().lock().await;
        let _cerrada = sesion_cerrada();
        let dir = DirDePrueba::nuevo("rekey-no-abre");
        let ruta = dir.ruta().join("keyring.db");
        base_con_una_entrada(&ruta, "aún-más-vieja").await;
        let antes = std::fs::read(&ruta).unwrap();

        let resultado = rekey_en(&ruta, "la-vieja", "la-nueva").await;

        assert!(matches!(resultado, RekeyResultado::NoAbre));
        assert_eq!(
            std::fs::read(&ruta).unwrap(),
            antes,
            "una base que la vieja no abre no se puede tocar, ni un byte"
        );
        assert!(
            abrir(&antes, "aún-más-vieja").is_some(),
            "y sigue abriendo con la contraseña con la que estaba"
        );
    }

    #[tokio::test]
    async fn sin_base_en_el_disco_no_hay_nada_que_re_cifrar_y_no_se_crea_una() {
        // Una máquina nueva: la maestra de la base que se cree al primer guardado
        // será la de ahora. Crear un archivo acá la dejaría con un contenido que
        // nadie pidió.
        let _sesion = estado_de_la_sesion().lock().await;
        let _cerrada = sesion_cerrada();
        let dir = DirDePrueba::nuevo("rekey-sin-base");
        let ruta = dir.ruta().join("keyring.db");

        let resultado = rekey_en(&ruta, "la-vieja", "la-nueva").await;

        assert!(matches!(resultado, RekeyResultado::Hecho));
        assert!(!ruta.exists(), "no tiene que aparecer una base de la nada");
        assert_eq!(
            std::fs::read_dir(dir.ruta()).unwrap().count(),
            0,
            "tampoco un temporal"
        );
    }

    #[tokio::test]
    async fn una_base_que_no_se_puede_leer_es_un_error_y_no_un_hecho() {
        // Distinto de «no hay base»: acá hay algo en la ruta que no se puede leer.
        // Darlo por hecho le diría a PAM que el llavero quedó al día.
        let _sesion = estado_de_la_sesion().lock().await;
        let _cerrada = sesion_cerrada();
        let dir = DirDePrueba::nuevo("rekey-ilegible");
        let ruta = dir.ruta().join("keyring.db");
        std::fs::create_dir(&ruta).unwrap();

        let resultado = rekey_en(&ruta, "la-vieja", "la-nueva").await;

        assert!(matches!(resultado, RekeyResultado::Error(_)));
    }

    #[tokio::test]
    async fn si_la_sesion_tenia_la_vieja_en_memoria_pasa_a_la_nueva() {
        // Si se quedara con la vieja, el próximo guardado volvería a cifrar la
        // base con una contraseña que el inicio de sesión ya no forma, y el
        // rekey se deshacería solo.
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion(Some("la-vieja"));
        let dir = DirDePrueba::nuevo("rekey-memoria");
        let ruta = dir.ruta().join("keyring.db");
        base_con_una_entrada(&ruta, "la-vieja").await;

        let resultado = rekey_en(&ruta, "la-vieja", "la-nueva").await;

        assert!(matches!(resultado, RekeyResultado::Hecho));
        assert_eq!(maestra_en_memoria().as_deref(), Some("la-nueva"));
    }

    #[tokio::test]
    async fn con_el_llavero_cerrado_el_rekey_no_abre_la_sesion() {
        // Sin maestra en memoria no hay sesión que seguir: el próximo inicio de
        // sesión, con la nueva, abre la base. Poner la nueva en memoria acá sería
        // abrir el llavero sin que nadie haya iniciado sesión. Se mira la
        // memoria y no `master_password()`, que cae a `VASAK_KEYRING_PASSWORD`.
        let _sesion = estado_de_la_sesion().lock().await;
        let _cerrada = sesion_cerrada();
        let dir = DirDePrueba::nuevo("rekey-cerrado");
        let ruta = dir.ruta().join("keyring.db");
        base_con_una_entrada(&ruta, "la-vieja").await;

        let resultado = rekey_en(&ruta, "la-vieja", "la-nueva").await;

        assert!(matches!(resultado, RekeyResultado::Hecho));
        assert_eq!(maestra_en_memoria(), None);
    }

    #[tokio::test]
    async fn una_maestra_en_memoria_que_no_es_la_vieja_no_se_pisa() {
        // El rekey sólo sigue a la sesión si tenía exactamente la vieja. Si tenía
        // otra (la sesión abrió con otra cosa), no es quién para cambiarla.
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion(Some("otra-distinta"));
        let dir = DirDePrueba::nuevo("rekey-otra-memoria");
        let ruta = dir.ruta().join("keyring.db");
        base_con_una_entrada(&ruta, "la-vieja").await;

        let resultado = rekey_en(&ruta, "la-vieja", "la-nueva").await;

        assert!(matches!(resultado, RekeyResultado::Hecho));
        assert_eq!(maestra_en_memoria().as_deref(), Some("otra-distinta"));
    }

    #[tokio::test]
    async fn si_no_abre_la_maestra_en_memoria_tampoco_cambia() {
        // Con la base sin tocar, seguir a la sesión a la nueva la dejaría con una
        // contraseña que no abre nada del disco.
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion(Some("la-vieja"));
        let dir = DirDePrueba::nuevo("rekey-no-abre-memoria");
        let ruta = dir.ruta().join("keyring.db");
        base_con_una_entrada(&ruta, "aún-más-vieja").await;

        let resultado = rekey_en(&ruta, "la-vieja", "la-nueva").await;

        assert!(matches!(resultado, RekeyResultado::NoAbre));
        assert_eq!(maestra_en_memoria().as_deref(), Some("la-vieja"));
    }

    // ── El cambio de /etc/machine-id (vasak-keyring#38) ──
    //
    // La sal de la maestra sale de `/etc/machine-id`. Si cambia, la maestra que
    // entrega el inicio de sesión ya no abre la base y no hay contraseña vieja que
    // tipear. El demonio deja al lado de la base con qué `machine-id` se cifró, y
    // el diálogo lo usa para re-derivar con la sal de antes.

    /// Un `machine-id` que no es el de esta máquina.
    const MACHINE_ID_VIEJO: &str = "0000000000000000000000000000dead-el-de-antes";

    /// El `machine-id` de esta máquina. Sin él no hay qué comparar: mejor fallar
    /// diciéndolo que pasar en vacío.
    fn machine_id_de_ahora() -> String {
        let id = vasak_keyring_derivacion::machine_id();
        assert!(
            !id.is_empty(),
            "estas pruebas necesitan un /etc/machine-id legible"
        );
        id
    }

    /// Deja una marca con `id` al lado de la base de las pruebas, a mano y sin
    /// pasar por el código que se prueba.
    fn marca_a_mano(id: &str) {
        std::fs::write(machine_sidecar_path(&base_de_las_pruebas()), id)
            .expect("no se pudo escribir la marca");
    }

    fn marca_en_disco() -> Option<String> {
        std::fs::read_to_string(machine_sidecar_path(&base_de_las_pruebas())).ok()
    }

    #[test]
    fn la_marca_se_llama_como_la_base_con_machine_al_final() {
        let base = std::path::Path::new("/algun/lado/keyring.db");

        assert_eq!(
            machine_sidecar_path(base),
            PathBuf::from("/algun/lado/keyring.db.machine")
        );
    }

    #[test]
    fn la_marca_guarda_el_machine_id_de_ahora_y_no_la_lee_nadie_mas_que_el_dueno() {
        use std::os::unix::fs::PermissionsExt;
        let dir = DirDePrueba::nuevo("marca-escribir");
        let base = dir.ruta().join("keyring.db");

        write_machine_sidecar(&base);

        let marca = machine_sidecar_path(&base);
        assert_eq!(
            std::fs::read_to_string(&marca).expect("la marca quedó escrita"),
            machine_id_de_ahora(),
            "la marca es exactamente el machine-id de la sal, sin nada más"
        );
        assert_eq!(
            std::fs::metadata(&marca).unwrap().permissions().mode() & 0o777,
            0o600,
            "no hay motivo para que la marca sea más abierta que la base"
        );
    }

    #[test]
    fn leer_la_marca_devuelve_lo_escrito_sin_los_espacios_de_los_bordes() {
        let dir = DirDePrueba::nuevo("marca-leer");
        let base = dir.ruta().join("keyring.db");

        std::fs::write(machine_sidecar_path(&base), format!("{MACHINE_ID_VIEJO}\n")).unwrap();

        assert_eq!(
            read_machine_sidecar(&base).as_deref(),
            Some(MACHINE_ID_VIEJO)
        );
    }

    #[test]
    fn una_marca_que_falta_o_esta_vacia_es_no_tener_marca() {
        let dir = DirDePrueba::nuevo("marca-ausente");
        let base = dir.ruta().join("keyring.db");
        assert_eq!(read_machine_sidecar(&base), None, "no hay archivo");

        for vacia in ["", "   ", "\n", " \t\n"] {
            std::fs::write(machine_sidecar_path(&base), vacia).unwrap();
            assert_eq!(
                read_machine_sidecar(&base),
                None,
                "{vacia:?} no es un machine-id: re-derivar con la sal vacía sería inventar"
            );
        }
    }

    #[tokio::test]
    async fn guardar_la_base_deja_la_marca_con_el_machine_id_de_ahora() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        set_master_password("la-de-la-prueba");
        let base = base_de_las_pruebas();
        std::fs::create_dir_all(base.parent().unwrap()).unwrap();
        assert_eq!(marca_en_disco(), None, "parte sin marca");

        write_to(&base, &[entrada(b"algo")]).expect("con la sesión abierta se guarda");

        assert_eq!(marca_en_disco(), Some(machine_id_de_ahora()));
    }

    #[tokio::test]
    async fn guardar_la_base_reemplaza_una_marca_vieja_porque_ahora_esta_cifrada_con_la_de_ahora() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        set_master_password("la-de-la-prueba");
        let base = base_de_las_pruebas();
        std::fs::create_dir_all(base.parent().unwrap()).unwrap();
        marca_a_mano(MACHINE_ID_VIEJO);

        write_to(&base, &[entrada(b"algo")]).expect("con la sesión abierta se guarda");

        assert_eq!(
            marca_en_disco(),
            Some(machine_id_de_ahora()),
            "una marca que dijera «viejo» sobre una base ya re-cifrada mandaría al \
             diálogo a re-derivar con una sal que no es la que se usó"
        );
    }

    #[tokio::test]
    async fn sin_marca_o_con_la_de_ahora_no_hay_machine_id_desajustado() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        base_cifrada_con("la-vieja").await;

        assert_eq!(mismatched_machine_id(), "", "una base de antes: sin marca");

        marca_a_mano(&machine_id_de_ahora());
        assert_eq!(mismatched_machine_id(), "", "coincide: nada que recuperar");
    }

    #[tokio::test]
    async fn una_marca_distinta_de_la_de_ahora_se_informa() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        base_cifrada_con("la-vieja").await;

        marca_a_mano(MACHINE_ID_VIEJO);

        assert_eq!(mismatched_machine_id(), MACHINE_ID_VIEJO);
    }

    /// El contrato con el diálogo: la propiedad que lee por el bus, con ese
    /// nombre. Si cambia, el diálogo deja de enterarse y la base sigue sin abrir.
    #[tokio::test]
    async fn el_dialogo_lee_por_el_bus_con_que_machine_id_se_cifro_la_base() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        base_cifrada_con("la-vieja").await;
        let (desbloqueo, _estado, demonio, cliente) = desbloqueo().await;
        demonio
            .object_server()
            .at(RUTA_DEL_DESBLOQUEO, desbloqueo)
            .await
            .expect("no se pudo publicar el desbloqueo");

        assert_eq!(machine_id_desajustado_por_el_bus(&cliente).await, "");
        marca_a_mano(MACHINE_ID_VIEJO);
        assert_eq!(
            machine_id_desajustado_por_el_bus(&cliente).await,
            MACHINE_ID_VIEJO
        );
        marca_a_mano(&machine_id_de_ahora());
        assert_eq!(machine_id_desajustado_por_el_bus(&cliente).await, "");
    }

    async fn machine_id_desajustado_por_el_bus(cliente: &zbus::Connection) -> String {
        let respuesta = llamar(
            cliente,
            RUTA_DEL_DESBLOQUEO,
            "org.freedesktop.DBus.Properties",
            "Get",
            &(IFACE_DEL_DESBLOQUEO, "MismatchedMachineId"),
        )
        .await
        .expect("la propiedad MismatchedMachineId existe");
        let valor: OwnedValue = respuesta.body().deserialize().expect("un valor");
        String::try_from(valor).expect("una cadena")
    }

    /// Lo central: la recuperación no es destructiva. Una base con la marca de
    /// otra máquina y una maestra que no la abre no se toca, no se re-cifra y no
    /// pierde la marca: es lo único que permite que el diálogo la recupere
    /// después.
    #[tokio::test]
    async fn una_maestra_que_no_abre_una_base_de_otro_machine_id_no_la_toca_ni_borra_la_marca() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let original = base_cifrada_con("la-vieja").await;
        marca_a_mano(MACHINE_ID_VIEJO);
        remember_rejected_login("la-nueva");
        let (desbloqueo, estado, _demonio, _cliente) = desbloqueo().await;

        let abierto = desbloqueo
            .aplicar_sin_turno("una-que-no-abre")
            .await
            .expect("una maestra que no abre no es un error");

        assert!(!abierto);
        assert_eq!(
            std::fs::read(base_de_las_pruebas()).unwrap(),
            original,
            "la base queda byte a byte como estaba: no se re-cifra con lo que no abrió"
        );
        assert_eq!(
            marca_en_disco().as_deref(),
            Some(MACHINE_ID_VIEJO),
            "la marca sigue diciendo con qué machine-id se cifró"
        );
        assert_eq!(mismatched_machine_id(), MACHINE_ID_VIEJO);
        assert_eq!(
            rejected_login().as_deref().map(String::as_str),
            Some("la-nueva"),
            "la maestra del login sigue esperando a que la base abra"
        );
        assert_eq!(maestra_en_memoria(), None, "no se adopta lo que no abrió");
        assert!(
            estado.lock().await.items.is_empty(),
            "no se cargó nada de una base que no se abrió"
        );
    }

    /// El camino de la recuperación entera, del lado del demonio: el diálogo
    /// re-deriva con la sal vieja y entrega la maestra que abre la base; el
    /// demonio la re-cifra con la de ahora y la marca pasa a ser la de ahora.
    #[tokio::test]
    async fn recuperada_con_la_maestra_vieja_la_base_pasa_a_la_de_ahora_sin_perder_nada() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        base_cifrada_con("la-vieja").await;
        marca_a_mano(MACHINE_ID_VIEJO);
        remember_rejected_login("la-nueva");
        let (desbloqueo, estado, _demonio, _cliente) = desbloqueo().await;

        let abierto = desbloqueo
            .aplicar_sin_turno("la-vieja")
            .await
            .expect("la maestra de antes abre la base");

        assert!(abierto);
        let crudo = std::fs::read(base_de_las_pruebas()).unwrap();
        let recifrada = crypto::decrypt_database(&crudo, "la-nueva")
            .expect("la base tiene que abrir con la maestra de ahora");
        assert_eq!(recifrada.items.len(), 1, "no se pierde la entrada");
        assert_eq!(recifrada.items[0].secret, b"el secreto de la persona");
        assert!(crypto::decrypt_database(&crudo, "la-vieja").is_err());
        assert_eq!(
            marca_en_disco(),
            Some(machine_id_de_ahora()),
            "re-cifrada con la de ahora: la marca es la de ahora"
        );
        assert_eq!(mismatched_machine_id(), "", "ya no hay nada que recuperar");
        assert_eq!(maestra_en_memoria().as_deref(), Some("la-nueva"));
        assert!(rejected_login().is_none());
        assert_eq!(estado.lock().await.items.len(), 1);
    }

    /// Abrir una base por la maestra de antes, sin que el inicio de sesión haya
    /// dejado otra para re-cifrar, no es motivo para tocar la marca: la base
    /// sigue cifrada con la sal del identificador viejo.
    #[tokio::test]
    async fn abrir_una_base_de_otro_machine_id_sin_login_rechazado_no_pisa_la_marca() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let original = base_cifrada_con("la-vieja").await;
        marca_a_mano(MACHINE_ID_VIEJO);
        let (desbloqueo, _estado, _demonio, _cliente) = desbloqueo().await;

        assert!(desbloqueo.aplicar_sin_turno("la-vieja").await.unwrap());

        assert_eq!(
            marca_en_disco().as_deref(),
            Some(MACHINE_ID_VIEJO),
            "el backfill es sólo para bases sin marca: no corrige una que ya la tiene"
        );
        assert_eq!(std::fs::read(base_de_las_pruebas()).unwrap(), original);
    }

    /// Una base de antes de este cambio: al abrir, queda registrada con el
    /// `machine-id` de ahora —es la maestra de ahora la que la abrió— y un cambio
    /// posterior ya se puede recuperar sin esperar al primer guardado.
    #[tokio::test]
    async fn abrir_una_base_sin_marca_la_registra_con_el_machine_id_de_ahora() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let original = base_cifrada_con("la-vieja").await;
        assert_eq!(marca_en_disco(), None, "parte sin marca");
        let (desbloqueo, _estado, _demonio, _cliente) = desbloqueo().await;

        assert!(desbloqueo.aplicar_sin_turno("la-vieja").await.unwrap());

        assert_eq!(marca_en_disco(), Some(machine_id_de_ahora()));
        assert_eq!(
            std::fs::read(base_de_las_pruebas()).unwrap(),
            original,
            "registrar la marca no re-escribe la base"
        );
    }

    #[tokio::test]
    async fn una_maestra_que_no_abre_no_registra_marca() {
        // Registrar el machine-id de ahora sobre una base que no se abrió sería
        // afirmar algo que no se sabe.
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        base_cifrada_con("la-vieja").await;
        let (desbloqueo, _estado, _demonio, _cliente) = desbloqueo().await;

        assert!(!desbloqueo.aplicar_sin_turno("equivocada").await.unwrap());

        assert_eq!(marca_en_disco(), None);
    }

    #[tokio::test]
    async fn sin_base_no_se_registra_una_marca() {
        // Una marca sin base mandaría al diálogo a re-derivar contra una base que
        // todavía no existe.
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        let (desbloqueo, _estado, _demonio, _cliente) = desbloqueo().await;

        assert!(desbloqueo.aplicar_sin_turno("la-primera").await.unwrap());

        assert_eq!(marca_en_disco(), None);
    }

    // ── La puerta se re-mira con el candado tomado, y lo protegido se esconde
    //    (#56, #57) ──

    /// El llavero de la prueba con el bus falso retenido: el sincronizador es
    /// este mismo proceso y el bus no contesta hasta que se sueltan permisos.
    async fn almacen_con_el_bus_retenido(compuerta: Arc<tokio::sync::Semaphore>) -> Almacen {
        let esperado = ejecutable_propio();
        let bus = BusFalso::nuevo(Some(DEL_SINCRONIZADOR), Some(std::process::id()))
            .con_compuerta(compuerta);
        let (demonio, cliente, preguntados, estado) =
            llavero_con_item_protegido_y_bus(Some(bus), &esperado).await;
        Almacen {
            demonio,
            cliente,
            preguntados,
            esperado,
            estado,
        }
    }

    /// Lanza `metodo` sobre el ítem del almacén como el sincronizador, y mientras
    /// el demonio espera la respuesta del bus —ya decidió con la puerta vieja—
    /// cambia el esquema del ítem a otro cuya puerta el sincronizador no pasa.
    /// Si `cambiar` es falso no toca nada (el control).
    async fn llamar_con_la_puerta_cambiada<B>(
        almacen: &Almacen,
        compuerta: &tokio::sync::Semaphore,
        metodo: &str,
        cuerpo: &B,
        cambiar: bool,
    ) -> zbus::Result<zbus::Message>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
    {
        let llamada = almacen.llamar_como(DEL_SINCRONIZADOR, ITEM, IFACE_ITEM, metodo, cuerpo);
        let carrera = async {
            let n_previas = almacen.preguntados().await.len();
            tokio::time::timeout(test_bus::ESPERA, async {
                while almacen.preguntados().await.len() == n_previas {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("el demonio no le preguntó al bus por la puerta");
            if cambiar {
                almacen
                    .estado
                    .lock()
                    .await
                    .items
                    .get_mut(ITEM)
                    .expect("el ítem del almacén")
                    .attributes
                    .insert(ATRIBUTO_ESQUEMA.to_string(), ASSISTANT_SCHEMA.to_string());
            }
            compuerta.add_permits(100);
        };
        tokio::join!(llamada, carrera).0
    }

    /// #56: si entre el chequeo de la puerta y la escritura la puerta del ítem
    /// pasó a una que lo autorizado no cubre, `SetSecret` falla cerrado y no
    /// escribe. Sin la segunda mirada, escribía con la autorización vieja.
    #[tokio::test]
    async fn set_secret_no_escribe_si_la_puerta_cambio_antes_del_candado() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        la_base_es_la_de_las_pruebas();
        let compuerta = Arc::new(tokio::sync::Semaphore::new(0));
        let almacen = almacen_con_el_bus_retenido(Arc::clone(&compuerta)).await;

        let error = llamar_con_la_puerta_cambiada(
            &almacen,
            &compuerta,
            "SetSecret",
            &(secreto("escrita con la puerta vieja"),),
            true,
        )
        .await
        .expect_err("la puerta cambió: no se escribe con la autorización vieja");

        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        assert_eq!(
            almacen.estado.lock().await.items[ITEM].secret,
            b"la clave del almacen",
            "el secreto no puede haber cambiado"
        );
    }

    /// #56, `Item.Delete`: lo mismo, y el ítem sigue en su colección.
    #[tokio::test]
    async fn item_delete_no_borra_si_la_puerta_cambio_antes_del_candado() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        la_base_es_la_de_las_pruebas();
        let compuerta = Arc::new(tokio::sync::Semaphore::new(0));
        let almacen = almacen_con_el_bus_retenido(Arc::clone(&compuerta)).await;

        let error = llamar_con_la_puerta_cambiada(&almacen, &compuerta, "Delete", &(), true)
            .await
            .expect_err("la puerta cambió: no se borra con la autorización vieja");

        assert_eq!(
            nombre_del_error(&error),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        let estado = almacen.estado.lock().await;
        assert!(estado.items.contains_key(ITEM), "el ítem sigue existiendo");
        assert!(estado.collections[COLECCION_DEL_LOGIN]
            .items
            .contains(&ITEM.to_string()));
    }

    /// Control de las dos de arriba: con el mismo montaje y la puerta sin
    /// cambiar, el sincronizador sí escribe y sí borra. Sin esto, una segunda
    /// mirada que negara siempre dejaría las pruebas rojas en verde.
    #[tokio::test]
    async fn con_la_puerta_sin_cambiar_el_sincronizador_escribe_y_borra() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _abierta = sesion_abierta();
        la_base_es_la_de_las_pruebas();
        let compuerta = Arc::new(tokio::sync::Semaphore::new(0));
        let almacen = almacen_con_el_bus_retenido(Arc::clone(&compuerta)).await;

        llamar_con_la_puerta_cambiada(
            &almacen,
            &compuerta,
            "SetSecret",
            &(secreto("la nueva"),),
            false,
        )
        .await
        .expect("el sincronizador escribe su ítem");
        assert_eq!(almacen.estado.lock().await.items[ITEM].secret, b"la nueva");

        llamar_con_la_puerta_cambiada(&almacen, &compuerta, "Delete", &(), false)
            .await
            .expect("el sincronizador borra su ítem");
        assert!(!almacen.estado.lock().await.items.contains_key(ITEM));
    }

    /// Las rutas de la propiedad `Items` de la colección, según quién pregunte
    /// (`None`: un `Get` sin emisor).
    async fn items_de_la_coleccion(almacen: &Almacen, emisor: Option<&str>) -> Vec<String> {
        let cuerpo = (IFACE_COLECCION, "Items");
        let respuesta = match emisor {
            Some(emisor) => {
                almacen
                    .llamar_como(
                        emisor,
                        COLECCION_DEL_LOGIN,
                        IFACE_PROPIEDADES,
                        "Get",
                        &cuerpo,
                    )
                    .await
            }
            None => {
                llamar(
                    &almacen.cliente,
                    COLECCION_DEL_LOGIN,
                    IFACE_PROPIEDADES,
                    "Get",
                    &cuerpo,
                )
                .await
            }
        }
        .expect("Properties.Get de Items");
        let valor: OwnedValue = respuesta.body().deserialize().expect("variante");
        let rutas: Vec<OwnedObjectPath> = valor.try_into().expect("ao");
        rutas.iter().map(|r| r.to_string()).collect()
    }

    /// #57: la propiedad `Items` no enumera lo protegido para quien no pasa la
    /// puerta, ni sin emisor; al autorizado se lo muestra; el del portal, a nadie.
    #[tokio::test]
    async fn la_propiedad_items_esconde_los_protegidos() {
        let _sesion = estado_de_la_sesion().lock().await;
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        for (emisor, ve_el_almacen) in [
            (Some(DE_UN_IMPOSTOR), false),
            (None, false),
            (Some(DEL_SINCRONIZADOR), true),
        ] {
            let rutas = items_de_la_coleccion(&almacen, emisor).await;
            assert!(
                rutas.iter().any(|r| r == ITEM_COMUN),
                "{emisor:?}: {rutas:?}"
            );
            assert_eq!(
                rutas.iter().any(|r| r == ITEM),
                ve_el_almacen,
                "Items para {emisor:?}: {rutas:?}"
            );
            assert!(!rutas.iter().any(|r| r == ITEM_DEL_PORTAL), "{emisor:?}");
        }
    }

    /// #57: `Locked`, `Created` y `Modified` del ítem protegido se niegan a quien
    /// no pasa la puerta sin nombrar el esquema; al autorizado y, en un ítem sin
    /// puerta, a cualquiera, se le contestan.
    #[tokio::test]
    async fn locked_created_y_modified_siguen_la_puerta_del_item() {
        let _sesion = estado_de_la_sesion().lock().await;
        let almacen = Almacen::con_el_sincronizador_propio(Some(DEL_SINCRONIZADOR)).await;

        for propiedad in ["Locked", "Created", "Modified"] {
            let error = almacen
                .llamar_como(
                    DE_UN_IMPOSTOR,
                    ITEM,
                    IFACE_PROPIEDADES,
                    "Get",
                    &(IFACE_ITEM, propiedad),
                )
                .await
                .expect_err("al impostor no se le dice nada del ítem protegido");
            assert_eq!(
                nombre_del_error(&error),
                "org.freedesktop.DBus.Error.AccessDenied",
                "{propiedad}"
            );
            if let zbus::Error::MethodError(_, Some(texto), _) = &error {
                assert!(
                    !texto.contains(ACCOUNTS_STORE_SCHEMA),
                    "{propiedad}: el texto no nombra el esquema: {texto}"
                );
            }

            for (emisor, item) in [
                (DEL_SINCRONIZADOR, ITEM),
                (DE_UN_IMPOSTOR, ITEM_COMUN),
                (DEL_SINCRONIZADOR, ITEM_COMUN),
            ] {
                almacen
                    .llamar_como(
                        emisor,
                        item,
                        IFACE_PROPIEDADES,
                        "Get",
                        &(IFACE_ITEM, propiedad),
                    )
                    .await
                    .unwrap_or_else(|e| panic!("{propiedad} de {item} para {emisor}: {e}"));
            }
        }
    }

    // vasak-keyring#59: borrar un ítem no puede dejar copias del secreto en disco.
    //
    // Pasan por el guardado real (`ItemInterface::persist_all`, el de `SetSecret`
    // y `Delete`) sobre la base de las pruebas, que es un directorio del proceso.

    /// Las copias que podrían guardar el secreto viejo: `.tmp`, `.bak` y las
    /// `.apartada-*`, al lado de la base de las pruebas.
    /// Falla cerrado: un `read_dir` que no se puede leer, o una entrada ilegible,
    /// cortan la prueba en vez de contarse como «no hay copias» —tragarse el error
    /// dejaría el guard dando un PASS falso—. El dir existe siempre que esto corre
    /// después de guardar; el caso del dir inexistente lo trata la limpieza inicial.
    fn copias_junto_a_la_base() -> Vec<std::path::PathBuf> {
        let dir = base_de_las_pruebas().parent().unwrap().to_path_buf();
        std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("no se pudo leer {}: {e}", dir.display()))
            .map(|entrada| {
                entrada
                    .expect("una entrada del directorio de la prueba no se pudo leer")
                    .path()
            })
            .filter(|p| {
                let n = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                n.ends_with(".tmp") || n.ends_with(".bak") || n.contains(".apartada-")
            })
            .collect()
    }

    fn quitar_copias_junto_a_la_base() {
        // En la limpieza inicial el directorio puede no existir todavía: eso no es
        // un fallo, a diferencia de un `read_dir` que falla con el dir presente.
        let dir = base_de_las_pruebas().parent().unwrap().to_path_buf();
        if !dir.exists() {
            return;
        }
        for p in copias_junto_a_la_base() {
            let _ = std::fs::remove_file(p);
        }
    }

    #[tokio::test]
    async fn borrar_un_item_no_deja_copias_del_secreto_en_disco() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        quitar_copias_junto_a_la_base();
        let (_desbloqueo, estado, demonio, _cliente) = llavero_abierto_sin_base().await;
        let item = ItemInterface {
            state: Arc::clone(&estado),
            conn: demonio.clone(),
            path: "/prueba/items/1".into(),
        };
        agregar(&estado, "/prueba/items/1", b"secreto-que-debe-desaparecer").await;
        agregar(&estado, "/prueba/items/2", b"el-que-queda").await;
        item.persist_all().await.expect("se guarda con los dos");

        // Borrar es sacar el ítem del estado y guardar.
        estado.lock().await.items.remove("/prueba/items/1");
        item.persist_all().await.expect("se guarda sin el borrado");

        assert_eq!(copias_junto_a_la_base(), Vec::<std::path::PathBuf>::new());
        let crudo = std::fs::read(base_de_las_pruebas()).unwrap();
        assert!(
            !crudo
                .windows(28)
                .any(|w| w == b"secreto-que-debe-desaparecer"),
            "el secreto viejo no puede quedar en claro"
        );
        let maestra = master_password().expect("el llavero está abierto");
        let db = crypto::decrypt_database(&crudo, maestra.as_str()).expect("la base abre");
        let secretos: Vec<Vec<u8>> = db.items.iter().map(|i| i.secret.clone()).collect();
        assert_eq!(secretos, vec![b"el-que-queda".to_vec()]);
    }

    #[tokio::test]
    async fn un_temporal_viejo_de_un_corte_no_sobrevive_a_la_siguiente_escritura() {
        let _sesion = estado_de_la_sesion().lock().await;
        let _estado = EstadoDelLogin::limpio();
        quitar_copias_junto_a_la_base();
        let (_desbloqueo, estado, demonio, _cliente) = llavero_abierto_sin_base().await;
        let item = ItemInterface {
            state: Arc::clone(&estado),
            conn: demonio.clone(),
            path: "/prueba/items/1".into(),
        };
        agregar(&estado, "/prueba/items/1", b"el-que-queda").await;
        // Lo que dejaría un corte entre escribir el temporal y renombrarlo.
        let tmp = base_de_las_pruebas().with_file_name("keyring.db.tmp");
        std::fs::write(&tmp, b"restos-con-el-secreto-viejo").unwrap();

        item.persist_all().await.expect("se guarda");

        assert_eq!(copias_junto_a_la_base(), Vec::<std::path::PathBuf>::new());
    }
}
