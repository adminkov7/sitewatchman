<?php
/**
 * Description: Reload environment console of the plugin.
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
 * Flushes the sandboxed execution state and terminates the secure administrative terminal session.
 *
 * Purges dynamic multi-request runtime variables and incomplete code block fragments from the internal storage option ledger.
 * Re-initializes native system session processes to safely locate active authentication tokens, invalidates access authorization
 * parameters alongside remote network topology tracking definitions to enforce strict session decay, and outputs a JSON-encoded
 * termination confirmation schema before cutting off thread execution.
 *
 * @since 1.0.0
 * @see get_option
 * @see update_option
 * @see wp_json_encode
 * @see wp_die
 *
 * @return void
 */
function swm7_reload() {
	// 1. Clean up standard accumulated console variables from wp_options.
	$swm_console = get_option( 'swm7_console', array() );
	if ( isset( $swm_console['console_vars'] ) ) {
		unset( $swm_console['console_vars'] );
	}
	if ( isset( $swm_console['partial'] ) ) {
		unset( $swm_console['partial'] );
	}
	update_option( 'swm7_console', $swm_console );

	// 2. 🔒 Destroying the console session on the server
	if ( session_status() === PHP_SESSION_NONE ) {
		session_start();
	}

	// Полностью стираем защитные флаги доступа к eval().
	unset( $_SESSION['swm_console_verified'] );
	unset( $_SESSION['swm_console_ip'] );

	// Возвращаем успешный ответ.
	echo wp_json_encode( array( 'output' => 'Success reload and session terminated!' ) );

	wp_die();
}
