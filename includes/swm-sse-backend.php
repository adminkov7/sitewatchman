<?php
/**
 * Description: Send a count of records of visitor.
 *
 * @package     SiteWatchmanPro
 * @author      Oleg Klenitsky <klenitskiy.oleg@mail.ru>
 * @copyright   2026 Oleg Klenitsky
 * @license     GPL-2.0-or-later
 * @version     1.0.0
 */

namespace sitewatchman\swm7;

if ( ! defined( 'ABSPATH' ) ) {
	exit();
}

/**
 * Dispatches structured payload streams to the client browser via Server-Sent Events (SSE).
 *
 * Validates and injects low-level HTTP headers to maintain an unbuffered, persistent
 * event-stream connection, handles input payload normalization for uniform string or array
 * architectures, and executes multi-level output buffer flushes to guarantee real-time delivery.
 *
 * @since 1.0.0
 * @see headers_sent
 * @see wp_json_encode
 * @see ob_get_level
 *
 * @param array|string $data Dynamic data array or raw JSON string structure containing state or metrics.
 * @return void
 */
function swm7_send_backend( $data ) {
	if ( ! headers_sent() ) {
		header( 'Content-Type: text/event-stream' );
		header( 'Cache-Control: no-cache, no-store, must-revalidate' );
		header( 'Connection: keep-alive' );
		header( 'Access-Control-Expose-Headers: *' );
		header( 'X-Accel-Buffering: no' );
	}

	// Декодируем, если пришла строка, для корректной повторной сборки пакета.
	$decoded_data = is_string( $data ) ? json_decode( $data, true ) : $data;
	$output_data  = is_null( $decoded_data ) ? $data : $decoded_data;

	$json_output = wp_json_encode( $output_data );

	if ( ! empty( $json_output ) ) {
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- SSE поток требует строгого формата data:, wp_json_encode безопасен.
		echo 'data: ' . $json_output . "\n\n";
	}

	while ( ob_get_level() > 0 ) {
		ob_end_flush();
	}
	flush();
}

/**
 * Orchestrates the persistent Server-Sent Events (SSE) polling loop for real-time admin dashboard updates.
 *
 * Verifies transaction legitimacy via anti-CSRF token matrices, isolates execution overhead by releasing
 * active PHP session locks, monitors telemetry divergence within a strict 45-second execution ceiling to
 * eliminate fatal timeouts, and intercepts row delta state increments to dynamically resolve, buffer,
 * and stream localized HTML component updates for admin metabox configurations.
 *
 * @since 1.0.0
 * @see check_ajax_referer
 * @see connection_aborted
 * @see wp_cache_flush_runtime
 * @see swm7_count_rows
 * @see swm7_send_backend
 * @see \sitewatchman\swm7\Swm7_Core::render_history_list_box()
 * @see \sitewatchman\swm7\Swm7_Core::render_robots_list_box()
 * @see \sitewatchman\swm7\Swm7_Core::render_black_list_box()
 *
 * @return void
 */
function swm7_sse_backend() {
	// We verify the token. If it does not match or has expired, we close the connection.
	if ( ! check_ajax_referer( 'swm7_admin_nonce', '_wpnonce', false ) ) {
		header( 'HTTP/1.0 403 Forbidden' );
		exit;
	}

	// We close the PHP session for the duration of the loop.
	if ( session_id() ) {
		session_write_close();
	}

	// We record the initial number of lines when the admin connects.
	$last_count = (int) swm7_count_rows();

	// We package the initial status into JSON.
	swm7_send_backend( wp_json_encode( array( 'status' => 'connected' ) ) );

	// We record the actual script start time to monitor the 60-second limit.
	$swm7_sse_start_time = time();

	// The loop runs until the 45th second of execution. It prevents a fatal error.
	while ( ( time() - $swm7_sse_start_time ) < 45 ) {

		// We check whether the user has closed the tab.
		if ( connection_aborted() ) {
			break;
		}

		if ( function_exists( 'wp_cache_flush_runtime' ) ) {
			wp_cache_flush_runtime();
		}

		$current_count = (int) swm7_count_rows();

		// If the number of rows has increased, we send a 'refresh' signal.
		if ( $current_count > $last_count ) {

			// Secure core class connection in an AJAX context.
			if ( ! class_exists( '\sitewatchman\swm7\Swm7_Core' ) ) {
				require_once dirname( __DIR__ ) . '/class-swm-core.php';
			}

			// We initialize the kernel object to call rendering methods.
			$core = new \sitewatchman\swm7\Swm7_Core();

			// We assemble fresh HTML for each metabox step-by-step using a buffer.
			ob_start();
			$core->render_history_list_box();
			$history_html = ob_get_clean();

			ob_start();
			$core->render_robots_list_box();
			$robots_html = ob_get_clean();

			ob_start();
			$core->render_black_list_box();
			$blacklist_html = ob_get_clean();

			// We are structuring the JSON packet for the frontend.
			$response_data = array(
				'fresh'          => true,
				'history_html'   => $history_html,
				'robots_html'    => $robots_html,
				'blacklist_html' => $blacklist_html,
			);

			// We are sending a structured JSON packet.
			swm7_send_backend( wp_json_encode( $response_data ) );

			$last_count = $current_count;
		} else {
			// If there are no changes, we send JSON with a ping flag.
			swm7_send_backend( wp_json_encode( array( 'status' => 'ping' ) ) );
		}

		sleep( 3 );
	}

	exit;
}

/**
 * Retrieves the total volumetric count of persistent visitor access log records using short-lived caching layers.
 *
 * Interrogates the high-performance object memory cache infrastructure to mitigate structural resource overhead,
 * falls back to an explicit low-level SQL database transaction to compute rows within the localized metrics table
 * during cache misses, and registers telemetry tallies with a 3-second lifespan constraint to optimize analytical stability.
 *
 * @since 1.0.0
 * @see wp_cache_get
 * @see wp_cache_set
 * @see \wpdb::get_var()
 *
 * @return int|string The calculated aggregate volume of visitor records maintained inside the database table.
 */
function swm7_count_rows() {
	global $wpdb;

	// Get the number of records from the memory cache.
	$count = wp_cache_get( 'swm7_visitors_total_count', 'sitewatchman' );

	// If there’s nothing in the cache, we go to the DB.
	if ( false === $count ) {
		$query = sprintf( 'SELECT COUNT(*) FROM %s', $wpdb->prefix . 'swm7_visitors' );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$count = $wpdb->get_var(
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Запрос не содержит пользовательского ввода.
			$query
		);

		// We write the result to the cache for 3 seconds.
		wp_cache_set( 'swm7_visitors_total_count', $count, 'sitewatchman', 3 );
	}

	return $count;
}
