<?php
/**
 * Description: Main function to build console.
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
 * Orchestrates the secure runtime parsing and evaluation pipeline for raw input code blocks via the developer console.
 *
 * Enforces strict administrative workspace authorization checks and verifies cryptographic anti-CSRF token matrices.
 * Implements multi-tier session state validations to prevent unauthorized interception, detects network topology changes
 * via structural IP binding, registers custom localized fault management hooks, and synchronizes persistent state
 * variables between requests. Leverages predictive code parsing subroutines to determine block completion, manages multi-stage
 * output buffer maps to capture runtime print execution streams, isolates catch blocks using global exception handling,
 * and commits freshly generated symbols to the database before terminating the pipeline.
 *
 * @since 1.0.0
 * @see current_user_can
 * @see wp_die
 * @see sanitize_text_field
 * @see wp_unslash
 * @see wp_verify_nonce
 * @see swm7_console_error
 * @see get_option
 * @see set_error_handler
 * @see filter_input
 * @see get_defined_vars
 * @see swm7_parse_code
 * @see ob_start
 * @see ob_get_contents
 * @see ob_end_clean
 * @see print_r
 * @see update_option
 * @see wp_json_encode
 * @see swm7_save_variables
 *
 * @return void
 */
function swm7_query() {
	// 1. Checking current user permissions (administrator only)
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( 'Error: Access Denied.', '', array( 'response' => 403 ) );
	}

	// 2. We verify the Nonce security key sent by JavaScript.
	$nonce = isset( $_POST['nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['nonce'] ) ) : '';

	if ( ! wp_verify_nonce( $nonce, 'swm7_admin_nonce' ) ) {
		wp_die( 'Error: Security Token Expired. Please reload page.', '', array( 'response' => 403 ) );
	}

	// === START OF SESSION SECURITY BLOCK ===
	if ( session_status() === PHP_SESSION_NONE ) {
		session_start();
	}

	// If the admin has not entered the security key in the popup interface, we block the execution of eval().
	if ( ! isset( $_SESSION['swm_console_verified'] ) || true !== $_SESSION['swm_console_verified'] ) {
		if ( function_exists( 'sitewatchman\swm7\swm7_console_error' ) ) {
			\sitewatchman\swm7\swm7_console_error( 'Console session is locked. Please enter your secret key.' );
		} else {
			swm7_console_error( 'Console session is locked. Please enter your secret key.' );
		}
		wp_die();
	}

	// Protection against IP address changes (network topology hijacking).
	$current_ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '0.0.0.0';
	if ( ! isset( $_SESSION['swm_console_ip'] ) || $_SESSION['swm_console_ip'] !== $current_ip ) {
		wp_die( 'Error: Network topology changed. Session terminated.', '', array( 'response' => 403 ) );
	}
	// === END OF SESSION SECURITY BLOCK ===

	// 3. We read the incoming PHP code from the `query` variable.
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
	$incoming_code = isset( $_POST['query'] ) ? trim( wp_unslash( $_POST['query'] ) ) : '';

	if ( empty( $incoming_code ) ) {
		wp_die( 'Error: Code is empty.' );
	}

	$swm_console = get_option( 'swm7_console', array() );

	// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- Essential for trapping warnings and notices during runtime evaluation of the admin console code without interrupting the AJAX response.
	set_error_handler( 'swm7_error_handler' );

	$_query = filter_input( INPUT_POST, 'query', FILTER_DEFAULT );

	if ( ! isset( $_query ) || ! $_query ) {
		return;
	}
	$query = str_replace( '&#39;', "'", $_query );

	$existing_vars = get_defined_vars();

	// restore console variables if they exist.
	if ( isset( $swm_console['console_vars'] ) ) {
		/* phpcs:disable WordPress.PHP.DontExtract.extract_extract */
		/* phpcs:disable Squiz.PHP.Eval.Discouraged */
		/* phpcs:disable WordPress.PHP.DiscouragedPHPFunctions.runtime_eval_eval */
		extract( eval( 'return ' . $swm_console['console_vars'] . ';' ) );
		/* phpcs:enable */
	}

	// append query to current partial query if there is one.
	if ( isset( $swm_console['partial'] ) ) {
		$query = $swm_console['partial'] . $query;
	}

	try {
		if ( swm7_parse_code( $query ) === false ) {
			$swm_console = get_option( 'swm7_console', array() );
			$response    = array();
			// start output buffer (to capture prints).
			ob_start();

			/* phpcs:disable Squiz.PHP.Eval.Discouraged */
			/* phpcs:disable WordPress.PHP.DiscouragedPHPFunctions.runtime_eval_eval */
			$rval = ( false !== strpos( $swm_console['code'], ';' ) ) ? eval( $swm_console['code'] ) : exit();
			/* phpcs:enable */

			$response['output'] = ob_get_contents();
			// quietly discard buffered output.
			ob_end_clean();

			if ( isset( $rval ) ) {
				// do it again, this time for the return value.
				ob_start();

				// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r -- Legitimate execution inside developer web console to format and display custom evaluated PHP return values.
				print_r( $rval );
				$response['rval'] = ob_get_contents();
				ob_end_clean();
			}

			// clear the code buffer.
			$swm_console['code']    = '';
			$swm_console['partial'] = '';
			update_option( 'swm7_console', $swm_console );

			print wp_json_encode( $response );
		} else {
			print wp_json_encode( array( 'output' => 'partial' ) );
		}
	} catch ( \Throwable $exception ) {
		if ( function_exists( 'sitewatchman\swm7\swm7_console_error' ) ) {
			\sitewatchman\swm7\swm7_console_error( $exception->getMessage() );
		} elseif ( function_exists( 'swm7_console_error' ) ) {
			swm7_console_error( $exception->getMessage() );
		} else {
			wp_send_json_error( array( 'error' => $exception->getMessage() ) );
		}
	}

	// store variables to swm_console option.
	$current_vars = get_defined_vars();
	$ignore       = array( 'query', 'response', 'rval', 'existing_vars', 'current_vars', '_SESSION' );

	swm7_save_variables( $existing_vars, $current_vars, $ignore );

	wp_die();
}

/**
 * Processes asynchronous background AJAX operations to authenticate the administrator and activate a console session.
 *
 * Enforces strict high-privilege workspace access validation, verifies anti-CSRF token matrices, and evaluates
 * incoming technical passwords against plain-text parameters stored in the primary plugin configuration array.
 * Upon a successful match, initializes native system session drivers, flags the execution environment state
 * as verified, and injects structural network topology tracking variables to mitigate hijack threat vectors.
 *
 * @since 1.0.0
 * @see current_user_can
 * @see wp_send_json_error
 * @see sanitize_text_field
 * @see wp_unslash
 * @see wp_verify_nonce
 * @see get_option
 * @see wp_send_json_success
 *
 * @return void
 */
function swm7_login_handler() {
	// 1. Checking current user permissions (site administrator only)
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( 'Error: Access Denied.', 403 );
	}

	// 2. Verifying the Nonce Security Key
	$nonce = isset( $_POST['nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['nonce'] ) ) : '';
	if ( ! wp_verify_nonce( $nonce, 'swm7_admin_nonce' ) ) {
		wp_send_json_error( 'Error: Security Token Expired. Please reload page.', 403 );
	}

	// 3. We receive the password sent from the Popup interface.
	$password = isset( $_POST['password'] ) ? sanitize_text_field( wp_unslash( $_POST['password'] ) ) : '';

	if ( empty( $password ) ) {
		wp_send_json_error( 'The security key cannot be empty.' );
	}

	// 4. We read the correct key stored in the plugin's settings array.
	$settings      = get_option( 'swm7_main_settings' );
	$encrypted_key = isset( $settings['php_eval_security'] ) ? trim( $settings['php_eval_security'] ) : '';

	if ( empty( $encrypted_key ) ) {
		wp_send_json_error( 'The console is locked. Set the key in the plugin settings.' );
	}

	$secret_key = $encrypted_key;
	if ( function_exists( 'openssl_decrypt' ) && defined( 'AUTH_KEY' ) ) {
		$secret    = substr( AUTH_KEY, 0, 16 );
		$decrypted = openssl_decrypt( $encrypted_key, 'AES-128-ECB', $secret );
		if ( false !== $decrypted ) {
			$secret_key = $decrypted;
		}
	}

	// 5. Comparing the entered plaintext password with the decrypted key.
	if ( $password !== $secret_key ) {
		wp_send_json_error( 'Invalid console secret key.' );
	}

	// 6. The key worked. Activating a native, isolated PHP server session.
	if ( session_status() === PHP_SESSION_NONE ) {
		session_start();
	}

	$_SESSION['swm_console_verified'] = true;

	// Additional layer of protection: bind the session to the administrator's current IP address.
	$_SESSION['swm_console_ip'] = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '0.0.0.0';

	// Returning a success status in JavaScript.
	wp_send_json_success( 'The session has been successfully activated!' );
}
