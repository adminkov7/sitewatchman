<?php
/**
 * Description: Recording user block data by ID.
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
 * Processes asynchronous background AJAX operations to store structured blacklist metadata and synchronize server-side IP restrictions.
 *
 * Validates transaction anti-CSRF signatures and enforces high-privilege workspace capability checks before modifying security rules.
 * Interrogates object memory caches to optimize database record recovery, parses multi-line compound string fields via regular expression
 * filters to isolate distinct target host network addresses, scales down to global server execution blocks upon fallback, serializes
 * chronological temporal configuration arrays into strict JSON packets, updates relational database schemas, invalidates active cache references,
 * and delegates system processing to lower-level input/output streams to write automated server directives.
 *
 * @since 1.0.0
 * @see check_ajax_referer
 * @see current_user_can
 * @see wp_send_json_error
 * @see absint
 * @see wp_cache_get
 * @see \wpdb::prepare()
 * @see \wpdb::get_row()
 * @see wp_cache_set
 * @see preg_split
 * @see wp_strip_all_tags
 * @see filter_var
 * @see sanitize_text_field
 * @see rest_sanitize_ip
 * @see wp_json_encode
 * @see \wpdb::update()
 * @see wp_cache_delete
 * @see swm7_ip_ins_to_file
 * @see wp_send_json_success
 *
 * @return void
 */
function swm7_blacklist_ajax_handler() {
	check_ajax_referer( 'swm7_nonce', 'swm7_nonce' );

	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( 'Insufficient privileges to perform the operation.' );
	}

	$id = isset( $_POST['id'] ) ? absint( $_POST['id'] ) : 0;
	if ( ! $id ) {
		wp_send_json_error( 'Invalid record identifier.' );
	}

	global $wpdb;
	$table_name = $wpdb->prefix . 'swm7_visitors';

	$cache_key   = 'swm7_visitor_info_' . $id;
	$cache_group = 'swm7_visitors';
	$visitor_row = wp_cache_get( $cache_key, $cache_group );

	if ( false === $visitor_row ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$visitor_row = $wpdb->get_row(
			$wpdb->prepare(
				'SELECT user_ip FROM %i WHERE id = %d',
				$table_name,
				$id
			),
			ARRAY_A
		);

		wp_cache_set( $cache_key, $visitor_row, $cache_group, MINUTE_IN_SECONDS );
	}

	$raw_ip_field = ! empty( $visitor_row['user_ip'] ) ? $visitor_row['user_ip'] : '';

	// Extract the first line (up to the <br> tag), which contains the raw IP address.
	$user_ip = '';
	if ( ! empty( $raw_ip_field ) ) {
		// We split the source string by the `<br>` tag or a line break.
		$parts = preg_split( '/[\r\n<]+/', $raw_ip_field );

		// We take the very first element (index 0) and strip it of whitespace.
		if ( is_array( $parts ) && isset( $parts[0] ) ) {
			$user_ip = trim( wp_strip_all_tags( $parts[0] ) );
		}
	}

	// A safeguard in case parsing fails or the IP is invalid.
	if ( empty( $user_ip ) || ! filter_var( $user_ip, FILTER_VALIDATE_IP ) ) {
		$raw_ip  = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '127.0.0.1';
		$user_ip = rest_sanitize_ip( $raw_ip );
	}

	// 5. We collect the data array for blocking and securely clear it.
	$blacklist_data = array(
		'ban_start_date' => isset( $_POST['ban_start_date'] ) ? sanitize_text_field( wp_unslash( $_POST['ban_start_date'] ) ) : '',
		'ban_end_date'   => isset( $_POST['ban_end_date'] ) ? sanitize_text_field( wp_unslash( $_POST['ban_end_date'] ) ) : '',
		'ban_message'    => isset( $_POST['ban_message'] ) ? sanitize_text_field( wp_unslash( $_POST['ban_message'] ) ) : '',
	);

	$json_data = wp_json_encode( $blacklist_data );

	// 6. We perform a safe update of a row in the database.
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
	$updated = $wpdb->update(
		$table_name,
		array( 'black_list' => $json_data ),
		array( 'id' => $id ),
		array( '%s' ),
		array( '%d' )
	);

	if ( false === $updated ) {
		wp_send_json_error( 'Failed to update the data in the database.' );
	}

	wp_cache_delete( $cache_key, $cache_group );

	// 7. Immediately afterwards, we write the IP address to the .htaccess file.
	$htaccess_updated = swm7_ip_ins_to_file( $user_ip );

	if ( $htaccess_updated ) {
		// Success: sending the object that swm.js is waiting for.
		wp_send_json_success(
			array(
				'message'     => 'Data successfully saved.',
				'notice_text' => 'Data successfully saved.',
				'notice_type' => 'success',
			)
		);
	} else {
		// Write error: notifying the administrator about file permissions.
		wp_send_json_error( 'Database updated. Error writing to .htaccess.' );
	}
}
