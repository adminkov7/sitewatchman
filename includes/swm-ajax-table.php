<?php
/**
 * Description: Dynamic screen update (table of visits).
 *
 * @package     SiteWatchmanPro
 * @author      Oleg Klenitsky <klenitskiy.oleg@mail.ru>
 * @copyright   2026 Oleg Klenitsky
 * @license     GPL-2.0-or-later
 * @version     1.0.0
 */

namespace sitewatchman\swm7;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Processes asynchronous background AJAX routing, pagination filters, and bulk ledger mutations for the main logs view.
 *
 * Enforces strict anti-CSRF token verification metrics, normalizes incoming asynchronous POST variables into standard GET parameter maps
 * to preserve native WordPress core list table sorting hooks, intercepts bulk database commands, and implements multi-stage output buffering
 * to assemble refreshed structural grid markups. Additionally, handles conditional modal window injections, flushes object caching registries,
 * evaluates query status deltas to compile precise three-tier notifications, and transmits a unified JSON response package.
 *
 * @since 1.0.0
 * @see check_ajax_referer
 * @see sanitize_text_field
 * @see set_current_screen
 * @see \sitewatchman\swm7\swm7_Visitors::process_bulk_action()
 * @see \sitewatchman\swm7\swm7_Visitors::prepare_items()
 * @see \sitewatchman\swm7\swm7_Visitors::display()
 * @see swm7_win_popup
 * @see \wpdb::flush()
 * @see wp_cache_delete
 * @see wp_cache_incr
 * @see \sitewatchman\swm7\Swm7_Core::render_black_list_box()
 * @see wp_send_json_success
 *
 * @return void
 */
function swm7_filter_table_ajax_handler() {
	check_ajax_referer( 'swm7_nonce', 'swm7_nonce' );

	// We intercept the display mode from the AJAX POST request and inject it into the GET request for the WP core.
	// This is critical for WP_List_Table, as the WP core's internal pagination and sorting methods work only with $_GET.
	$sync_params = array( 'mode', 'paged', 'orderby', 'order', 'filter_level1_role', 'filter_level1_time', 'filter_level1_country', 'filter_level1_search', 'filter_level2_visit' );
	foreach ( $sync_params as $param ) {
		if ( isset( $_POST[ $param ] ) ) {
			$_GET[ $param ] = sanitize_text_field( wp_unslash( $_POST[ $param ] ) );
		}
	}

	// We use the default value for the display mode if it wasn't provided.
	if ( ! isset( $_GET['mode'] ) ) {
		$_GET['mode'] = 'list';
	}

	if ( function_exists( 'set_current_screen' ) ) {
		set_current_screen( 'toplevel_page_swm7_visitors' );
	}

	$wp_list_table = new swm7_Visitors();

	// 2. We are launching bulk action processing.
	// If it was a 'report', PHP will execute it and terminate, returning a redirect_url.
	// If it was a 'delete' or 'clear' operation, PHP will modify the database and return here.
	$bulk_result = $wp_list_table->process_bulk_action();

	// 3. BUFFERING: Assembling fresh HTML for the table from the database following changes.
	ob_start();
	$wp_list_table->prepare_items();
	$wp_list_table->display();
	$table_html = ob_get_clean();

	// 4. We intercept the popup window's HTML.
	$popup_html = '';
	if ( ! empty( $_POST['btns_service'] ) ) {
		ob_start();
		swm7_win_popup();
		$popup_html = ob_get_clean();
	}

	// 5. We generate a three-color notification based on the database results.
	$notice_text = '';
	$notice_type = 'success';

	if ( $bulk_result && is_array( $bulk_result ) ) {
		$action = $bulk_result['action'];
		$sent   = (int) $bulk_result['sent_count'];
		$actual = (int) $bulk_result['affected_rows'];

		if ( 'delete' === $action ) {
			if ( $sent === $actual && $sent > 0 ) {
				// Green: All selected records have been successfully deleted.
				$notice_type = 'success';
				$notice_text = sprintf( 'Records successfully deleted: %d из %d.', $actual, $sent );
			} elseif ( $actual > 0 && $actual < $sent ) {
				// Yellow: The numbers did not match due to non-empty `black_list` fields.
				$notice_type = 'warning';
				$notice_text = sprintf( 'Note: Removed only %d records from %d of the declared ones. The remaining entries are protected because the blacklist field is not empty. First, run "Clear".', $actual, $sent );
			} else {
				// Red: Nothing has been deleted; all elements are protected by a lock.
				$notice_type = 'error';
				$notice_text = sprintf( 'Removal rejected: 0 of %d records deleted. All selected items contain active data in the blacklist field.', $sent );
			}
		} elseif ( 'clear' === $action ) {
			$notice_type = 'success';
			$notice_text = sprintf( 'Protection removed: Blacklist fields successfully cleared for %d records.', $actual );
		}
	}

	// System response including notice data.
	$blacklist_html = '';
	if ( class_exists( '\sitewatchman\swm7\Swm7_Core' ) ) {
		$swm7_core = method_exists( '\sitewatchman\swm7\Swm7_Core', 'get_instance' )
			? \sitewatchman\swm7\swm7_Core::get_instance()
			: null;

		if ( $swm7_core && method_exists( $swm7_core, 'render_black_list_box' ) ) {
			global $wpdb;

			// 1. Принудительно очищаем кэш запросов самого объекта $wpdb
			$wpdb->flush();

			// 2. Полностью сбрасываем объектный кэш WordPress для группы посетителей
			wp_cache_delete( 'swm7_cache_version', 'swm7_visitors_group' );
			wp_cache_incr( 'swm7_cache_version', 1, 'swm7_visitors_group' );

			ob_start();
			$swm7_core->render_black_list_box();
			$blacklist_html = ob_get_clean();
		}
	}

	// System response including notice data and freshly generated blacklist HTML.
	wp_send_json_success(
		array(
			'html'           => $table_html,
			'popup'          => $popup_html,
			'notice_text'    => $notice_text,
			'notice_type'    => $notice_type,
			'blacklist_html' => $blacklist_html,
		)
	);
}
