/**
 * Que el candado de Cargo y el npm de Tauri digan la misma minor.
 *
 * La aplicación vive en `prompt/src-tauri`, miembro del workspace Cargo cuya
 * raíz es el repo: el `Cargo.lock` que gobierna al prompt es el de la raíz.
 *
 * Dos cosas se rompen en silencio si se desalinean:
 *
 * 1. El CLI de Tauri corta `tauri build` si la minor de `@tauri-apps/cli` y de
 *    `@tauri-apps/api` no coincide con la del crate `tauri`.
 * 2. El crate `tauri` 2.11.x no compila: con `muda` 0.19 el macro
 *    `do_menu_item` pierde la variante `UnexpectedMenuKind` (E0599). El tope lo
 *    ponía `tauri-plugin-config-manager`, que arrastraba `tauri-plugin` sobre
 *    `tauri-utils` 2.11 y empujaba a `tauri` a 2.11.6.
 *
 * El piso de abajo sube junto con la nota
 * `vasak.bibliotecasAtrasadas["@tauri-apps/api y @tauri-apps/cli"]` del
 * `package.json`: cuando el ecosistema soporte la minor siguiente, se saca la
 * nota y se sube el piso.
 */

import { describe, expect, test } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const RUTA_CANDADO = process.env.CANDADO_TAURI_RUTA ?? fileURLToPath(new URL('../../Cargo.lock', import.meta.url));
const MINOR_MINIMA = 12;

const manifiesto = (await Bun.file(new URL('../package.json', import.meta.url)).json()) as {
	dependencies: Record<string, string>;
	devDependencies: Record<string, string>;
};

/** `~2.12`, `^2.12.1` o `2.12.0` → 12. */
function minorDe(rango: string): number {
	const coincidencia = /(\d+)\.(\d+)/.exec(rango);
	if (!coincidencia) throw new Error(`rango sin minor: ${rango}`);
	return Number(coincidencia[2]);
}

/** Versión del crate `name` en el texto de un `Cargo.lock`. */
function versionDelCrate(candado: string, name: string): string {
	const bloque = candado
		.split('[[package]]')
		.find((texto) => new RegExp(`^\\s*name = "${name}"\\s*$`, 'm').test(texto));
	const version = bloque ? /^version = "([^"]+)"/m.exec(bloque)?.[1] : undefined;
	if (!version) throw new Error(`el candado no tiene el crate ${name}`);
	return version;
}

describe('el candado de Tauri', () => {
	test('el Cargo.lock de la raíz del repo existe', () => {
		expect(existsSync(RUTA_CANDADO)).toBe(true);
	});

	const candado = existsSync(RUTA_CANDADO) ? readFileSync(RUTA_CANDADO, 'utf8') : '';

	test('la minor del crate tauri es la misma que la del cli y la del api de npm', () => {
		const crate = minorDe(versionDelCrate(candado, 'tauri'));
		const cli = minorDe(manifiesto.devDependencies['@tauri-apps/cli']);
		const api = minorDe(manifiesto.dependencies['@tauri-apps/api']);

		expect({ crate, cli, api }).toEqual({ crate, cli: crate, api: crate });
	});

	test(`el crate tauri no baja de la 2.${MINOR_MINIMA}, donde el build está roto`, () => {
		// Por debajo (2.11.x con muda 0.19) falla E0599 `UnexpectedMenuKind`.
		expect(minorDe(versionDelCrate(candado, 'tauri'))).toBeGreaterThanOrEqual(MINOR_MINIMA);
	});
});
