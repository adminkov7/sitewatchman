<?php
/**
 * Description: Console Autocomplete Feature.
 *
 * @package     SiteWatchmanPro
 * @author      Oleg Klenitsky <klenitskiy.oleg@mail.ru>
 * @copyright   2026 Oleg Klenitsky
 * @license     GPL-2.0-or-later
 * @version     1.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Processes asynchronous background AJAX endpoints to resolve command line completion signatures for the shell runtime.
 *
 * Enforces strict administrative capability checks and validates native PHP session initialization flags to prevent
 * state inspection inside locked environments. Extracts the active buffer payload string, isolated trailing command segments
 * via structural regular expression matchers, applies granular sanitation routines to resolve search tokens, and triggers
 * context lookup sequences before returning natural-sorted candidate arrays.
 *
 * @since 1.0.0
 * @see current_user_can
 * @see wp_send_json_error
 * @see wp_unslash
 * @see preg_match
 * @see sanitize_key
 * @see swm7_complete_add
 * @see natcasesort
 * @see wp_die
 * @see wp_json_encode
 *
 * @return void
 */
function swm7_complete() {
	// 1. Permission check.
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( 'Access Denied', 403 );
	}

	// 2. 🛡️ CSRF PROTECTION: Verify the nonce before starting a session.
	$nonce = isset( $_POST['nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['nonce'] ) ) : '';
	if ( ! wp_verify_nonce( $nonce, 'swm7_admin_nonce' ) ) {
		wp_send_json_error( 'Security Token Expired', 403 );
	}

	// 3. Checking the console interface session.
	if ( PHP_SESSION_NONE === session_status() ) {
		session_start();
	}

	if ( ! isset( $_SESSION['swm_console_verified'] ) || true !== $_SESSION['swm_console_verified'] ) {
		wp_send_json_error( 'Console session locked', 403 );
	}

	// 4. Secure data collection for autocomplete.
	// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Raw input verified below.
	$raw_partial = isset( $_POST['partial'] ) ? wp_unslash( $_POST['partial'] ) : '';

	if ( is_string( $raw_partial ) && '' !== trim( $raw_partial ) ) {
		$partial = stripslashes( trim( $raw_partial ) );

		// Regular expression to find the last phrase.
		if ( ! preg_match( '#([0-9a-z_-]+)$#i', $partial, $m ) ) {
			wp_die( wp_json_encode( array() ) );
		}

		// Extract the clean text from the first regex capture group and strictly sanitize it as a valid key string.
		$search = isset( $m[1] ) ? sanitize_key( $m[1] ) : '';

		if ( ! empty( $search ) ) {
			$candidates = swm7_complete_add( $search );
			natcasesort( $candidates );
			wp_die( wp_json_encode( array_values( $candidates ) ) );
		}
	}

	wp_die( wp_json_encode( array() ) );
}

/**
 * Compiles a filtered multi-dimensional index of matching architectural signatures across the active execution runtime environment.
 *
 * Scans internal and user-defined function registries appending invocation brackets, cross-references declared system and plugin classes
 * appending static scope resolution indicators, and maps defined constant maps utilizing case-sensitive prefix constraints. Additionally,
 * evaluates incoming strings against an immutable array of reserved engine keywords to return a unified, unique collection of matching candidate tokens.
 *
 * @since 1.0.0
 * @see get_defined_functions
 * @see get_declared_classes
 * @see get_defined_constants
 * @see str_starts_with
 *
 * @param string $search Target substring token located at the terminus of the terminal input line buffer.
 * @return array<int, string> A unique collection of candidate runtime identifiers matching the search criterion.
 */
function swm7_complete_add( $search ) {
	$m            = array();
	$search_lower = strtolower( $search );

	// 1. Filter functions (case-insensitive).
	$f = get_defined_functions();
	if ( isset( $f['internal'] ) && is_array( $f['internal'] ) ) {
		foreach ( $f['internal'] as $v ) {
			if ( str_starts_with( strtolower( $v ), $search_lower ) ) {
				$m[] = $v . '(';
			}
		}
	}
	if ( isset( $f['user'] ) && is_array( $f['user'] ) ) {
		foreach ( $f['user'] as $v ) {
			if ( str_starts_with( strtolower( $v ), $search_lower ) ) {
				$m[] = $v . '(';
			}
		}
	}

	// 2. Filter declared classes (case-insensitive).
	$c = get_declared_classes();
	if ( is_array( $c ) ) {
		foreach ( $c as $v ) {
			if ( str_starts_with( strtolower( $v ), $search_lower ) ) {
				$m[] = $v . '::';
			}
		}
	}

	// 3. Filter constants (strictly case-sensitive alignment).
	$constants = get_defined_constants();
	if ( is_array( $constants ) ) {
		foreach ( $constants as $k => $v ) {
			if ( str_starts_with( $k, $search ) ) {
				$m[] = $k;
			}
		}
	}

	// 4. List of reserved PHP keywords.
	/* phpcs:disable WordPress.Arrays.ArrayDeclarationSpacing.ArrayItemNoNewLine */
	$keywords = array(
		'abstract', 'and', 'array(', 'as', 'break',
		'case', 'catch', 'class', 'const', 'continue',
		'default', 'die(', 'do', 'echo(', 'else',
		'elseif', 'empty(', 'eval(', 'exception', 'extends',
		'exit(', 'final', 'for (', 'foreach (', 'function',
		'global', 'if', 'implements', 'include "', 'include_once "',
		'interface', 'isset(', 'list(', 'new', 'or',
		'print(', 'private', 'protected', 'public', 'require "',
		'require_once "', 'return', 'static', 'switch (', 'throw',
		'try', 'unset(', 'var', 'while', 'xor',
		'__FILE__', '__FUNCTION__', '__CLASS__', '__LINE__', '__METHOD__',
	);
	/* phpcs:enable */

	foreach ( $keywords as $keyword ) {
		if ( str_starts_with( strtolower( $keyword ), $search_lower ) ) {
			$m[] = $keyword;
		}
	}

	return array_values( array_unique( $m ) );
}
