//! The dialog that asks for the password when the login did not hand it over.
//!
//! The master password normally arrives from `pam_vasak_keyring` at login. When
//! that did not happen — the daemon was restarted mid-session, the login carried
//! no password (autologin, fingerprint), or PAM is not configured — the daemon
//! runs this, and it hands the password over through the same private interface
//! the PAM module uses.
//!
//! One dialog, one answer, and the process is gone: it is spawned per request
//! rather than left resident, because a WebKit process costs about 150 MB and an
//! unlock is asked for a handful of times in the life of a session.
//!
//! The exit code is the answer — 0 unlocked, anything else did not. The daemon
//! checks its own state anyway; this only saves it from waiting.

use tauri::{WebviewUrl, WebviewWindowBuilder};
use zeroize::Zeroizing;

pub mod canal;
pub mod pinentry;
pub mod secret_service;
pub mod ssh_askpass;

const WINDOW_LABEL: &str = "unlock-dialog";
const DIALOG_WIDTH: f64 = 460.0;
const DIALOG_HEIGHT: f64 = 340.0;

const KEYRING_SERVICE: &str = "org.freedesktop.secrets";
const KEYRING_PATH: &str = "/org/vasak/keyring";
const KEYRING_INTERFACE: &str = "org.vasak.Keyring";
const UNLOCK_METHOD: &str = "Unlock";
const RESET_METHOD: &str = "Reset";
const LOGIN_REJECTED_PROPERTY: &str = "LoginPasswordRejected";
const MISMATCHED_MACHINE_ID_PROPERTY: &str = "MismatchedMachineId";

/// El nonce de lanzamiento que el demonio escribió en stdin al arrancar este
/// diálogo. `Unlock`/`Reset` lo reenvían para probarle al demonio que son el
/// proceso que él lanzó y no otro que hizo `execve` a este binario para pasar su
/// puerta de identidad (TOCTOU de `is_the_prompter`, vasak-keyring#72).
struct LaunchNonce(String);

/// Lee el nonce de lanzamiento de la primera línea de stdin, adonde el demonio
/// lo escribe al lanzar el diálogo (nunca por argumento ni variable de entorno:
/// mismo-uid los lee). Si no llega nada —el diálogo se corrió a mano, sin
/// demonio— queda vacío, y un nonce vacío el demonio lo rechaza, que es lo
/// correcto fuera de su flujo.
fn leer_nonce_de_lanzamiento() -> String {
    use std::io::BufRead;
    let mut linea = String::new();
    let _ = std::io::stdin().lock().read_line(&mut linea);
    linea.trim_end_matches(['\r', '\n']).to_string()
}

/// Hands the password to the daemon.
///
/// `Ok(false)` is a real answer — that password does not open the database —
/// and only `Err` means nobody replied. The dialog tells those two apart
/// because they call for different things: retyping, or giving up.
#[tauri::command]
async fn unlock(password: String, nonce: tauri::State<'_, LaunchNonce>) -> Result<bool, String> {
    // El nonce de lanzamiento que el demonio pasó por stdin; `Unlock`/`Reset` lo
    // exigen para cerrar el TOCTOU de la puerta de identidad del demonio.
    let nonce = nonce.0.clone();

    // Se manda la maestra derivada y no la contraseña escrita, igual que hace el
    // módulo de PAM: los dos caminos tienen que derivar idéntico o la base que
    // crea uno no la abre el otro. Ver el crate `vasak-keyring-derivacion`.
    //
    // La escrita se envuelve igual para que no quede en memoria más de lo
    // necesario, aunque acá no salga del proceso.
    let password = Zeroizing::new(password);
    let maestra = vasak_keyring_derivacion::derivar_maestra(&password)?;

    let connection = zbus::Connection::session()
        .await
        .map_err(|error| format!("{error}"))?;

    if enviar_maestra(&connection, &maestra, &nonce).await? {
        return Ok(true);
    }

    // La maestra de ahora no abrió la base. Si `/etc/machine-id` cambió —disco
    // clonado, reinstalación, contenedor—, la base está cifrada con la maestra de
    // la sal de antes, y ninguna contraseña que se teclee la forma: lo que cambió
    // es la sal, no la contraseña. El demonio dice con qué `machine-id` se cifró;
    // se re-deriva con esa sal y, si abre, el demonio la re-cifra con la del
    // inicio de sesión de ahora (vasak-keyring#38). Vacío = nada que recuperar.
    let viejo = machine_id_desajustado(&connection).await;
    if viejo.is_empty() {
        return Ok(false);
    }
    let maestra_vieja = vasak_keyring_derivacion::derivar_con_sal(
        &password,
        &vasak_keyring_derivacion::sal_desde(&viejo),
    )?;
    enviar_maestra(&connection, &maestra_vieja, &nonce).await
}

/// Entrega una maestra derivada por el método `Unlock` del demonio y devuelve si
/// abrió la base. Un error de D-Bus con mensaje se propaga tal cual: el demonio
/// lo escribe para que se lea (p. ej. cuánto falta tras tres intentos).
async fn enviar_maestra(
    connection: &zbus::Connection,
    maestra: &str,
    nonce: &str,
) -> Result<bool, String> {
    let reply = connection
        .call_method(
            Some(KEYRING_SERVICE),
            KEYRING_PATH,
            Some(KEYRING_INTERFACE),
            UNLOCK_METHOD,
            &(maestra, nonce),
        )
        .await
        .map_err(|error| match error {
            zbus::Error::MethodError(_, Some(message), _) => message,
            other => format!("{other}"),
        })?;

    reply
        .body()
        .deserialize::<bool>()
        .map_err(|error| format!("{error}"))
}

/// El `machine-id` con el que se cifró la base si difiere del de ahora; vacío si
/// no hay nada que recuperar o si no se pudo preguntar. Ante cualquier error,
/// vacío: el flujo normal del diálogo sigue sirviendo (vasak-keyring#38).
async fn machine_id_desajustado(connection: &zbus::Connection) -> String {
    let Ok(proxy) =
        zbus::Proxy::new(connection, KEYRING_SERVICE, KEYRING_PATH, KEYRING_INTERFACE).await
    else {
        return String::new();
    };
    proxy
        .get_property::<String>(MISMATCHED_MACHINE_ID_PROPERTY)
        .await
        .unwrap_or_default()
}

/// Si la contraseña con la que se inició sesión no abrió el llavero
/// (vasak-keyring#38): entonces lo que hay que pedir es la contraseña
/// **anterior** de la cuenta, y el diálogo lo dice. Ante cualquier error, `false`:
/// el diálogo de siempre sigue sirviendo.
#[tauri::command]
async fn login_password_rejected() -> bool {
    let Ok(connection) = zbus::Connection::session().await else {
        return false;
    };
    let Ok(proxy) = zbus::Proxy::new(
        &connection,
        KEYRING_SERVICE,
        KEYRING_PATH,
        KEYRING_INTERFACE,
    )
    .await
    else {
        return false;
    };
    proxy
        .get_property::<bool>(LOGIN_REJECTED_PROPERTY)
        .await
        .unwrap_or(false)
}

/// Aparta el llavero que no abre y empieza uno vacío con la contraseña del
/// inicio de sesión. No manda ninguna contraseña: el demonio usa la que le
/// entregó el inicio de sesión. Devuelve dónde quedó el apartado.
#[tauri::command]
async fn reset(nonce: tauri::State<'_, LaunchNonce>) -> Result<String, String> {
    let nonce = nonce.0.clone();
    let connection = zbus::Connection::session()
        .await
        .map_err(|error| format!("{error}"))?;

    let reply = connection
        .call_method(
            Some(KEYRING_SERVICE),
            KEYRING_PATH,
            Some(KEYRING_INTERFACE),
            RESET_METHOD,
            &(nonce.as_str(),),
        )
        .await
        .map_err(|error| match error {
            zbus::Error::MethodError(_, Some(message), _) => message,
            other => format!("{other}"),
        })?;

    reply
        .body()
        .deserialize::<String>()
        .map_err(|error| format!("{error}"))
}

/// Ends the process with the answer in the exit code.
#[tauri::command]
fn finish(app: tauri::AppHandle, unlocked: bool) {
    app.exit(if unlocked { 0 } else { 1 });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Antes de que Tauri tome el proceso: el demonio escribió el nonce en stdin
    // y hay que leerlo mientras el descriptor sigue siendo el de la tubería.
    let nonce = leer_nonce_de_lanzamiento();
    tauri::Builder::default()
        .plugin(tauri_plugin_config_manager::init())
        .plugin(tauri_plugin_vicons::init())
        .manage(LaunchNonce(nonce))
        .invoke_handler(tauri::generate_handler![
            unlock,
            finish,
            login_password_rejected,
            reset
        ])
        .setup(|app| {
            let window = WebviewWindowBuilder::new(app, WINDOW_LABEL, WebviewUrl::default())
                .title("Desbloquear el llavero")
                .inner_size(DIALOG_WIDTH, DIALOG_HEIGHT)
                .resizable(false)
                .decorations(false)
                .transparent(true)
                .center()
                // It is asking about something happening right now, and it holds
                // whatever asked for a secret: it must not end up behind it.
                .always_on_top(true)
                .build()?;

            // Closing the window with no answer is a no, and the daemon has to
            // hear it rather than wait for a process that is already gone.
            let handle = app.handle().clone();
            window.on_window_event(move |event| {
                if matches!(event, tauri::WindowEvent::CloseRequested { .. }) {
                    handle.exit(1);
                }
            });

            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

// ---------------------------------------------------------------------------
// La frase de una clave SSH
// ---------------------------------------------------------------------------

const SSH_WINDOW_LABEL: &str = "ssh-askpass";
const SSH_DIALOG_HEIGHT: f64 = 320.0;

const GPG_WINDOW_LABEL: &str = "gpg-pinentry";
// Un poco más alta que la de SSH: el texto lo escribe `gpg-agent` y suele traer
// la huella de la clave y para qué se la está usando, en varias líneas.
const GPG_DIALOG_HEIGHT: f64 = 360.0;

/// Lo que la ventana necesita saber para preguntar.
#[derive(Clone, serde::Serialize)]
struct SshRequest {
    key_name: String,
    key_path: Option<String>,
    prompt: String,
}

/// Guarda la frase si se pidió recordarla, y se la entrega a ssh.
///
/// El proceso termina acá: la frase ya salió por el descriptor que ssh está
/// leyendo y no hay nada más que hacer con ella.
#[tauri::command]
async fn ssh_answer(
    state: tauri::State<'_, SshRequest>,
    passphrase: String,
    remember: bool,
) -> Result<(), String> {
    let passphrase = Zeroizing::new(passphrase);

    if remember {
        if let Some(path) = state.key_path.clone() {
            // Que no se pueda guardar no es motivo para no entregarla: la
            // conexión de ahora funciona igual y la próxima vez se vuelve a
            // preguntar, que es exactamente lo que pasaba antes de todo esto.
            match secret_service::Keyring::open().await {
                Ok(keyring) => {
                    let label = format!("Frase de la clave SSH {}", state.key_name);
                    if let Err(error) = keyring.remember(&path, passphrase.as_str(), &label).await {
                        eprintln!("[vasak-ssh-askpass] no se pudo guardar la frase: {error}");
                    }
                }
                Err(error) => {
                    eprintln!("[vasak-ssh-askpass] no se pudo abrir el llavero: {error}")
                }
            }
        }
    }

    ssh_askpass::answer(passphrase.as_str())
}

/// Nadie escribió nada.
#[tauri::command]
fn ssh_cancel() {
    ssh_askpass::give_up()
}

#[tauri::command]
fn ssh_request(state: tauri::State<'_, SshRequest>) -> SshRequest {
    state.inner().clone()
}

// ---------------------------------------------------------------------------
// El usuario y la contraseña de un remoto de git por HTTPS
// ---------------------------------------------------------------------------

const GIT_WINDOW_LABEL: &str = "git-credential";
const GIT_DIALOG_HEIGHT: f64 = 320.0;

/// Entrega lo que se escribió a git y termina.
///
/// No se guarda acá: lo guarda el credential helper de git (libsecret, o sea
/// este llavero) recién cuando el servidor lo aceptó, que es lo que evita
/// recordar una contraseña mal escrita.
#[tauri::command]
fn git_answer(value: String) {
    let value = Zeroizing::new(value);
    ssh_askpass::answer(value.as_str())
}

#[tauri::command]
fn git_cancel() {
    ssh_askpass::give_up()
}

#[tauri::command]
fn git_request(state: tauri::State<'_, ssh_askpass::GitPrompt>) -> ssh_askpass::GitPrompt {
    state.inner().clone()
}

/// El diálogo que pide el usuario o la contraseña de un remoto de git.
fn run_git_credential(prompt: ssh_askpass::GitPrompt) {
    tauri::Builder::default()
        .plugin(tauri_plugin_config_manager::init())
        .plugin(tauri_plugin_vicons::init())
        .manage(prompt)
        .invoke_handler(tauri::generate_handler![
            git_request,
            git_answer,
            git_cancel
        ])
        .setup(|app| {
            let window = WebviewWindowBuilder::new(
                app,
                GIT_WINDOW_LABEL,
                WebviewUrl::App("index.html#/git".into()),
            )
            .title("Iniciar sesión en git")
            .inner_size(DIALOG_WIDTH, GIT_DIALOG_HEIGHT)
            .resizable(false)
            .decorations(false)
            .transparent(true)
            .center()
            // Del otro lado hay un git esperando, igual que con ssh.
            .always_on_top(true)
            .build()?;

            window.on_window_event(|event| {
                if matches!(event, tauri::WindowEvent::CloseRequested { .. }) {
                    ssh_askpass::give_up();
                }
            });

            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

/// El diálogo que pide la frase de una clave SSH.
pub fn run_ssh_askpass() {
    let request = ssh_askpass::start();
    if let Some(git) = request.git {
        return run_git_credential(git);
    }
    let state = SshRequest {
        key_name: request.key_name(),
        key_path: request.key_path.clone(),
        prompt: request.prompt.clone(),
    };

    tauri::Builder::default()
        .plugin(tauri_plugin_config_manager::init())
        .plugin(tauri_plugin_vicons::init())
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            ssh_request,
            ssh_answer,
            ssh_cancel
        ])
        .setup(|app| {
            let window = WebviewWindowBuilder::new(
                app,
                SSH_WINDOW_LABEL,
                WebviewUrl::App("index.html#/ssh".into()),
            )
            .title("Clave SSH")
            .inner_size(DIALOG_WIDTH, SSH_DIALOG_HEIGHT)
            .resizable(false)
            .decorations(false)
            .transparent(true)
            .center()
            // Del otro lado hay un ssh esperando: si la ventana queda detrás de
            // algo, la conexión se cuelga sin que se vea por qué.
            .always_on_top(true)
            .build()?;

            window.on_window_event(|event| {
                if matches!(event, tauri::WindowEvent::CloseRequested { .. }) {
                    ssh_askpass::give_up();
                }
            });

            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

/// Lo que la ventana de GPG necesita saber, tal como se lo pasó el proceso que
/// habla con el agente.
#[derive(Clone, serde::Serialize)]
struct GpgRequest {
    modo: String,
    descripcion: String,
    etiqueta: String,
    titulo: String,
    error: String,
}

#[tauri::command]
fn gpg_request(state: tauri::State<'_, GpgRequest>) -> GpgRequest {
    state.inner().clone()
}

/// Entrega la respuesta al proceso que habla con el agente. No vuelve.
///
/// Para un aviso o una confirmación la frase viene vacía y lo que cuenta es que
/// el proceso termine bien: el padre lee el código de salida, no el texto.
#[tauri::command]
fn gpg_answer(passphrase: String) {
    let passphrase = Zeroizing::new(passphrase);
    canal::responder(passphrase.as_str())
}

/// Nadie contestó.
#[tauri::command]
fn gpg_cancel() {
    canal::rendirse()
}

/// El diálogo que pide la contraseña que GPG necesita.
///
/// Lo lanza `vasak-pinentry` con `--dialogo`, y el pedido llega por el entorno:
/// la lista de argumentos de un proceso la puede leer cualquiera con `ps`, y la
/// descripción dice de qué clave se trata.
pub fn run_pinentry_dialog() {
    // Antes que nada, y antes de que Tauri cargue una sola biblioteca gráfica.
    canal::apartar_salida();

    let leer = |clave: &str| std::env::var(clave).unwrap_or_default();
    let state = GpgRequest {
        modo: {
            let modo = leer("VASAK_PINENTRY_MODO");
            if modo.is_empty() {
                "frase".to_string()
            } else {
                modo
            }
        },
        descripcion: leer("VASAK_PINENTRY_DESC"),
        etiqueta: leer("VASAK_PINENTRY_ETIQUETA"),
        titulo: leer("VASAK_PINENTRY_TITULO"),
        error: leer("VASAK_PINENTRY_ERROR"),
    };

    tauri::Builder::default()
        .plugin(tauri_plugin_config_manager::init())
        .plugin(tauri_plugin_vicons::init())
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            gpg_request,
            gpg_answer,
            gpg_cancel
        ])
        .setup(|app| {
            let window = WebviewWindowBuilder::new(
                app,
                GPG_WINDOW_LABEL,
                WebviewUrl::App("index.html#/gpg".into()),
            )
            .title("GPG")
            .inner_size(DIALOG_WIDTH, GPG_DIALOG_HEIGHT)
            .resizable(false)
            .decorations(false)
            .transparent(true)
            .center()
            // Del otro lado hay un gpg esperando: si la ventana queda detrás de
            // algo, la operación se cuelga sin que se vea por qué.
            .always_on_top(true)
            .build()?;

            window.on_window_event(|event| {
                if matches!(event, tauri::WindowEvent::CloseRequested { .. }) {
                    canal::rendirse();
                }
            });

            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Las ventanas a las que la capacidad les da permiso.
    fn windows_with_capability() -> Vec<String> {
        let capability: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
        capability["windows"]
            .as_array()
            .expect("la capacidad nombra sus ventanas")
            .iter()
            .map(|window| window.as_str().unwrap().to_string())
            .collect()
    }

    /// Una ventana que no figura en la capacidad no puede llamar a los
    /// complementos: el diálogo de git se abriría sin el tema ni los iconos del
    /// sistema, y sin ningún error a la vista.
    #[test]
    fn la_ventana_de_git_tiene_permisos() {
        assert!(
            windows_with_capability().contains(&GIT_WINDOW_LABEL.to_string()),
            "falta «{GIT_WINDOW_LABEL}» en capabilities/default.json"
        );
    }

    /// Las que ya estaban no se pierden en el camino.
    #[test]
    fn las_ventanas_que_ya_tenian_permisos_los_conservan() {
        let windows = windows_with_capability();
        for label in [WINDOW_LABEL, SSH_WINDOW_LABEL] {
            assert!(windows.contains(&label.to_string()), "falta «{label}»");
        }
    }

    /// El diálogo re-deriva con la sal del `machine-id` guardado: esa maestra tiene
    /// que ser distinta de la de ahora, o reenviarla sería repetir el intento que
    /// ya falló (vasak-keyring#38).
    #[test]
    fn con_la_sal_del_machine_id_viejo_la_maestra_es_otra() {
        let ahora = vasak_keyring_derivacion::derivar_maestra("la-contraseña").unwrap();
        let sal_vieja = vasak_keyring_derivacion::sal_desde("el-machine-id-de-antes");
        let vieja = vasak_keyring_derivacion::derivar_con_sal("la-contraseña", &sal_vieja).unwrap();

        assert_ne!(*ahora, *vieja);
        // Y es la misma que daría la derivación de aquel entonces: la que abre la
        // base cifrada antes del cambio.
        let otra_vez = vasak_keyring_derivacion::derivar_con_sal(
            "la-contraseña",
            &vasak_keyring_derivacion::sal_desde("el-machine-id-de-antes"),
        )
        .unwrap();
        assert_eq!(*vieja, *otra_vez);
    }

    /// Una conexión punto a punto con el demonio del otro lado.
    async fn conexion_sin_demonio() -> (zbus::Connection, zbus::Connection) {
        let (a, b) = tokio::net::UnixStream::pair().unwrap();
        let servidor = zbus::connection::Builder::unix_stream(a)
            .server(zbus::Guid::generate())
            .unwrap()
            .p2p()
            .build();
        let cliente = zbus::connection::Builder::unix_stream(b).p2p().build();
        let (servidor, cliente) = tokio::join!(servidor, cliente);
        (cliente.unwrap(), servidor.unwrap())
    }

    /// Ante cualquier error, vacío: el diálogo no inventa una recuperación y el
    /// flujo de siempre sigue sirviendo.
    #[tokio::test]
    async fn si_el_demonio_no_contesta_no_hay_machine_id_desajustado() {
        let (cliente, servidor) = conexion_sin_demonio().await;
        // El demonio se cayó: la conexión se cierra del otro lado. Con el tope,
        // una regresión cuelga la prueba con un mensaje y no la corrida entera.
        drop(servidor);

        let respuesta = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            machine_id_desajustado(&cliente),
        )
        .await
        .expect("preguntarle a un demonio caído no puede colgar el diálogo");
        assert_eq!(respuesta, "");
    }

    /// La propiedad que lee el diálogo se llama como la que publica el demonio.
    #[test]
    fn la_propiedad_del_machine_id_se_llama_como_la_del_demonio() {
        assert_eq!(MISMATCHED_MACHINE_ID_PROPERTY, "MismatchedMachineId");
    }
}
