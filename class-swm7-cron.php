<?php
/**
 * Reflection-driven cron task scheduler and background auditor for SiteWatchman Pro.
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
 * Advanced cron event lifecycle manager and memory-resident task auditor.
 *
 * Coordinates scheduled background utility workflows including log maintenance and automated
 * ban expirations, while implementing low-level PHP Reflection API lookup subroutines to scan
 * active memory hooks, trace code file origins, and isolate or classify orphaned background events.
 *
 * @since      1.0.0
 */
class Swm7_Cron {

	/**
	 * Accumulated tally of registered cron hooks missing valid execution callbacks in code memory.
	 *
	 * @var int
	 */
	public $orphan_count = 0;

	/**
	 * Accumulated tally of background events dispatched by third-party or native plugin modules.
	 *
	 * @var int
	 */
	public $plugin_count = 0;

	/**
	 * Accumulated tally of background maintenance routines registered by active theme structures.
	 *
	 * @var int
	 */
	public $themes_count = 0;

	/**
	 * Accumulated tally of native subsystem events initiated by the core WordPress kernel.
	 *
	 * @var int
	 */
	public $wp_count = 0;

	/**
	 * Class constructor initializing cron action hooks and mapping callback methods.
	 *
	 * Registers internal background tasks with the native WordPress action loop to link
	 * daily schedule events to automated log purging and ban infrastructure cleanups.
	 *
	 * @since 1.0.0
	 */
	public function __construct() {
		add_action( 'swm7_daily_clean_logs', array( $this, 'swm7_do_daily_clean_logs' ) );
		add_action( 'swm7_daily_unban_user', array( $this, 'swm7_check_expired_bans' ) );
	}

	/**
	 * Registers and schedules core background events during plugin activation.
	 *
	 * Evaluates the active WordPress schedule registry and commits automated daily recurrence
	 * execution thresholds for the log rotation and unban subsystems if tasks are absent.
	 *
	 * @since 1.0.0
	 * @see wp_next_scheduled
	 * @see wp_schedule_event
	 * @return void
	 */
	public static function activate() {
		if ( ! wp_next_scheduled( 'swm7_daily_clean_logs' ) ) {
			wp_schedule_event( time(), 'daily', 'swm7_daily_clean_logs' );
		}

		if ( ! wp_next_scheduled( 'swm7_daily_unban_user' ) ) {
			wp_schedule_event( time(), 'daily', 'swm7_daily_unban_user' );
		}
	}

	/**
	 * Clears and removes core background event schedules during plugin deactivation.
	 *
	 * Intercepts active recurring chronological event timestamps allocated to the logging and
	 * infrastructure block engines, forcing immediate deletion to clean the native system runner state.
	 *
	 * @since 1.0.0
	 * @see wp_next_scheduled
	 * @see wp_unschedule_event
	 * @return void
	 */
	public static function deactivate() {
		$timestamp = wp_next_scheduled( 'swm7_daily_clean_logs' );
		if ( $timestamp ) {
			wp_unschedule_event( $timestamp, 'swm7_daily_clean_logs' );
		}

		$timestamp = wp_next_scheduled( 'swm7_daily_unban_user' );
		if ( $timestamp ) {
			wp_unschedule_event( $timestamp, 'swm7_daily_unban_user' );
		}
	}

	/**
	 * Scans the ledger for expired infrastructure blocks, flushes cache objects, and purges network boundaries.
	 *
	 * Executes a query targeting active serialized blacklist entries, processes date comparisons against
	 * threshold constraints, clears expired database block indices, purges volatile memory-resident WAF lookups,
	 * and dispatches compiled host arrays to perform bulk configurations directly on the server's .htaccess tables.
	 *
	 * @since 1.0.0
	 * @see json_decode
	 * @see delete_transient
	 * @see wp_cache_delete
	 * @see \sitewatchman\swm7\swm7_batch_ips_del_from_file
	 * @see wp_cache_incr
	 *
	 * @return void
	 */
	public function swm7_check_expired_bans() {
		global $wpdb;

		$table_name = $wpdb->prefix . 'swm7_visitors';
		$safe_table = esc_sql( $table_name );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$results = $wpdb->get_results( "SELECT id, user_ip, black_list FROM {$safe_table} WHERE black_list IS NOT NULL AND black_list != ''", ARRAY_A );

		if ( empty( $results ) ) {
			return;
		}

		$current_date = current_time( 'Y-m-d' );
		$has_changes  = false;
		$ips_to_unban = array();

		foreach ( $results as $row ) {
			$blacklist_data = json_decode( $row['black_list'], true );

			if ( ! is_array( $blacklist_data ) || empty( $blacklist_data['ban_end_date'] ) ) {
				continue;
			}

			if ( $current_date >= $blacklist_data['ban_end_date'] ) {

				$raw_ip_field = $row['user_ip'];
				$user_ip      = '';

				if ( ! empty( $raw_ip_field ) ) {
					$parts = preg_split( '/[\r\n<]+/', $raw_ip_field );
					if ( is_array( $parts ) && isset( $parts[0] ) ) {
						$user_ip = trim( wp_strip_all_tags( $parts[0] ) );
					}
				}

				if ( ! empty( $user_ip ) && filter_var( $user_ip, FILTER_VALIDATE_IP ) ) {
					$ips_to_unban[] = $user_ip;

					// We are deleting the WAF blocking cache transient.
					delete_transient( 'swm7_banned_' . md5( $user_ip ) );
				}

				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$wpdb->update(
					$table_name,
					array( 'black_list' => '' ),
					array( 'id' => $row['id'] ),
					array( '%s' ),
					array( '%d' )
				);

				wp_cache_delete( 'swm7_visitor_info_' . $row['id'], 'swm7_visitors' );
				$has_changes = true;
			}
		}

		if ( ! empty( $ips_to_unban ) ) {
			swm7_batch_ips_del_from_file( $ips_to_unban );
		}

		if ( $has_changes ) {
			wp_cache_incr( 'swm7_cache_version', 1, 'swm7_visitors_group' );
		}
	}

	/**
	 * Executes daily log rotation intervals and triggers architectural database optimization routines.
	 *
	 * Interrogates system configuration thresholds to calculate safe chronological boundary vectors,
	 * purges expired historical traffic logs from database spaces, executes direct system defragmentation
	 * optimizations to rebuild index tree footprints, and increments the global tracking cache group.
	 *
	 * @since 1.0.0
	 * @see get_option
	 * @see \wpdb::query()
	 * @see wp_cache_incr
	 *
	 * @return void
	 */
	public function swm7_do_daily_clean_logs() {
		global $wpdb;

		$settings = get_option( 'swm7_main_settings' );

		if ( empty( $settings['log_duration'] ) ) {
			return;
		}

		$days = intval( $settings['log_duration'] );
		if ( $days <= 0 ) {
			return;
		}

		$boundary_date = gmdate( 'Y-m-d H:i:s', strtotime( "-{$days} days" ) );
		$table_name    = $wpdb->prefix . 'swm7_visitors';
		$safe_table    = esc_sql( $table_name );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $safe_table ) ) === $safe_table ) {

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$safe_table} WHERE time_visit < %s", $boundary_date ) );

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$wpdb->query( "OPTIMIZE TABLE {$safe_table}" );

			wp_cache_incr( 'swm7_cache_version', 1, 'swm7_visitors_group' );
		}
	}

	/**
	 * Intercepts administrative requests to force clear scheduled hooks from the core engine.
	 *
	 * Evaluates incoming batch task datasets, enforces security verification checks via CSRF nonces,
	 * maps deep recursive sanitization layers across payload keys, and purges matching chronological
	 * task records from the native system calendar using hook demolition routines.
	 *
	 * @since 1.0.0
	 * @see wp_verify_nonce
	 * @see map_deep
	 * @see wp_clear_scheduled_hook
	 *
	 * @return void|string Optional message template configuration character text strings.
	 */
	private function swm7_delete_item_cron() {
		// 1. We verify that the POST request contains an array of selected tasks.
		if ( empty( $_POST['swm7_cron_tasks'] ) || ! is_array( $_POST['swm7_cron_tasks'] ) ) {
			return;
		}

		// 2. Synchronization with wp_nonce_field( 'swm7_nonce', 'swm7_nonce' ) from the form.
		if ( ! isset( $_POST['swm7_nonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['swm7_nonce'] ) ), 'swm7_nonce' ) ) {
			wp_die( 'Security error: invalid session token (nonce).' );
		}

		$sanitized_cron_tasks = map_deep( wp_unslash( $_POST['swm7_cron_tasks'] ), 'sanitize_text_field' );

		foreach ( $sanitized_cron_tasks as $hook_key => $value ) {
			$cron_key = sanitize_text_field( $hook_key );
			$pos      = strpos( (string) $value, 'cron' );

			if ( 0 === $pos ) {
				wp_clear_scheduled_hook( $cron_key );
			}
		}
	}

	/**
	 * Manages state counters and compiles structural row elements for the administrative cron table.
	 *
	 * Resets execution count metrics, routes optional batch maintenance deletion sequences, evaluates
	 * raw stringified cron schedules, tokenizes parameters, and invokes memory reflection lookup
	 * handlers to append verified directory names, file markers, and step layout states to the table rows.
	 *
	 * @since 1.0.0
	 * @see Swm7_Cron::swm7_delete_item_cron()
	 * @see Swm7_Cron::swm7_cron_view()
	 * @see Swm7_Cron::swm7_find_cron_source_by_memory()
	 *
	 * @param string|null $action Optional maintenance execution directive ('delete', 'refresh', or null).
	 * @return array<int, string> High-integrity array structure tracking structured task properties and filesystem layers.
	 */
	public function swm7_create_cron_table( $action = null ) {
		// Resetting counters before each table calculation.
		$this->orphan_count = 0;
		$this->plugin_count = 0;
		$this->themes_count = 0;
		$this->wp_count     = 0;

		// Initiate deletion (if 'delete' is passed, the method will clear the database).
		if ( 'delete' === $action ) {
			$this->swm7_delete_item_cron();
		}

		$list_crons    = $this->swm7_cron_view();
		$table_row     = explode( ';', $list_crons );
		$new_table_row = array();

		foreach ( $table_row as $item ) {
			if ( empty( $item ) ) {
				continue;
			}

			$val = explode( '|', $item );
			if ( ! empty( $val ) && isset( $val ) ) {
				if ( 'refresh' === $action || 'delete' === $action ) {
					$source_task     = $this->swm7_find_cron_source_by_memory( $val[0] );
					$new_table_row[] = $item . '|' . $source_task['dirname'] . '|' . $source_task['filename'] . '|' . $source_task['step'];
				} else {
					$new_table_row[] = $item . '|Source task||';
				}
			}
		}
		return $new_table_row;
	}

	/**
	 * Extracts and stringifies raw core scheduled cron tasks from the system options registry.
	 *
	 * Interrogates global database cron arrays, iterates through nested multi-dimensional matrices
	 * (tracking execution timestamps, hook tokens, schedule keys), converts unix integers to
	 * formatted human-readable date layouts, and compiles a single partitioned string layout.
	 *
	 * @since 1.0.0
	 * @see get_option
	 * @see wp_date
	 *
	 * @return string Serialized, delimited block layout of active chronological system events, or empty string.
	 */
	private function swm7_cron_view() {
		$val3 = get_option( 'cron' );
		if ( ! is_array( $val3 ) ) {
			return '';
		}

		$wp_cron = '';
		foreach ( $val3 as $timestamp => $cron ) {
			if ( is_array( $cron ) ) {
				foreach ( $cron as $key1 => $value1 ) {
					if ( is_array( $value1 ) ) {
						foreach ( $value1 as $key2 => $value2 ) {
							$schedule_name  = isset( $value2['schedule'] ) ? $value2['schedule'] : '';
							$formatted_date = wp_date( 'M j, Y -> H:i:s', $timestamp );
							$wp_cron        = $wp_cron . $key1 . '|' . $schedule_name . '|' . $formatted_date . ';';
						}
					}
				}
			}
		}
		return $wp_cron;
	}

	/**
	 * Scans active PHP filter memory arrays via Reflection API to locate exact task code origins.
	 *
	 * Interrogates the global filter registry, matches hooks against core system lists, decompiles active
	 * callback structures (Closure instances, object methods, static functions) using reflection subsystems
	 * to extract file tokens, increments categorical diagnostic counts, and returns formatted path layouts.
	 *
	 * @since 1.0.0
	 * @global array $wp_filter Global WordPress hooks architecture repository.
	 * @see \ReflectionMethod::getFileName()
	 * @see \ReflectionFunction::getFileName()
	 * @see wp_normalize_path
	 *
	 * @param string|int $hook_name The operational identifier token or hook key matching the cron record.
	 * @return array{dirname: string, filename: string, step: string} Clean directory path, target file name, and step presentation layout class.
	 */
	private function swm7_find_cron_source_by_memory( $hook_name ) {
		global $wp_filter;

		// List of standard WordPress core system tasks.
		$wp_core_cron_white_list = array(
			'wp_version_check',
			'wp_update_plugins',
			'wp_update_themes',
			'wp_scheduled_delete',
			'wp_scheduled_auto_draft_delete',
			'wp_privacy_delete_old_export_files',
			'wp_maybe_auto_update',
			'recovery_mode_clean_expired_keys',
			'wp_delete_temp_updater_backups',
		);

		// Default status (if the source could not be determined).
		$result = array(
			'dirname'  => '⏳ DYNAMIC TASK',
			'filename' => 'Callback not loaded or modified',
			'step'     => 'step5',
		);

		// If the input is neither a string nor a number, we prevent a TypeError.
		if ( ! is_string( $hook_name ) && ! is_int( $hook_name ) ) {
			++$this->orphan_count;
			return $result;
		}

		// 1. Checking the WP core whitelist.
		if ( in_array( $hook_name, $wp_core_cron_white_list, true ) ) {
			++$this->wp_count;
			$result['dirname']  = 'wp-includes (Ядро)';
			$result['filename'] = 'List of WP system filters';
			$result['step']     = 'step2';
			return $result;
		}

		// 2. If the hook is not registered in the filter memory at all.
		if ( ! isset( $wp_filter[ $hook_name ] ) ) {
			++$this->orphan_count;
			$result['dirname']  = '⚠️ THE LOST TASK';
			$result['filename'] = 'The hook is registered in the database but is missing from the code.';
			return $result;
		}

		$wp_hook_object = $wp_filter[ $hook_name ];
		$file_path      = '';

		// Bypassing hook priorities and callbacks.
		foreach ( $wp_hook_object->callbacks as $priority => $callbacks ) {
			foreach ( $callbacks as $callback_item ) {
				$function_data = $callback_item['function'];

				try {
					// Case A: An array of the form `array($object, 'method')` or `array('Class', 'method')`.
					if ( is_array( $function_data ) && isset( $function_data[0], $function_data[1] ) ) {
						$class_or_obj = $function_data[0];
						$method_name  = $function_data[1];

						if ( is_object( $class_or_obj ) ) {
							$reflection = new \ReflectionMethod( $class_or_obj, $method_name );
							$file_path  = $reflection->getFileName();
						} elseif ( is_string( $class_or_obj ) && class_exists( $class_or_obj ) ) {
							if ( method_exists( $class_or_obj, $method_name ) ) {
								$reflection = new \ReflectionMethod( $class_or_obj, $method_name );
								$file_path  = $reflection->getFileName();
							}
						}
					} elseif ( $function_data instanceof \Closure ) {
						// Case B: Anonymous function (Closure).
						$reflection         = new \ReflectionFunction( $function_data );
						$file_path          = $reflection->getFileName();
						$result['filename'] = 'Анонимная функция (Closure)';
					} elseif ( is_string( $function_data ) && function_exists( $function_data ) ) {
						// Case C: Standard global string function.
						$reflection = new \ReflectionFunction( $function_data );
						$file_path  = $reflection->getFileName();
					}
				} catch ( \ReflectionException $e ) {
					// We isolate exceptions to prevent the entire admin panel from crashing due to faulty third-party plugins.
					continue;
				}

				if ( ! empty( $file_path ) ) {
					// Path successfully found; breaking out of nested loops.
					break 2;
				}
			}
		}

		// If you went through everything, but the path to the file is empty.
		if ( empty( $file_path ) ) {
			++$this->orphan_count;
			return $result;
		}

		// 3. We distribute and format the paths for output to the administrator.
		$file_path    = wp_normalize_path( $file_path );
		$plugins_path = wp_normalize_path( WP_PLUGIN_DIR );
		$themes_path  = wp_normalize_path( get_theme_root() );

		if ( strpos( $file_path, $plugins_path ) !== false ) {
			++$this->plugin_count;
			$result['step']     = 'step4';
			$result['dirname']  = str_replace( $plugins_path, 'wp-content/plugins', dirname( $file_path ) );
			$result['filename'] = basename( $file_path );
		} elseif ( strpos( $file_path, $themes_path ) !== false ) {
			++$this->themes_count;
			$result['step']     = 'step3';
			$result['dirname']  = str_replace( $themes_path, 'wp-content/themes', dirname( $file_path ) );
			$result['filename'] = basename( $file_path );
		} else {
			++$this->wp_count;
			$result['step'] = ( strpos( $file_path, '/wp-includes/' ) !== false ) ? 'step2' : 'step1';

			// ✅ Instead of ABSPATH we use normalized get_home_path()
			if ( function_exists( 'get_home_path' ) ) {
				$home_path = wp_normalize_path( get_home_path() );
			} else {
				require_once ABSPATH . 'wp-admin/includes/file.php';
				$home_path = wp_normalize_path( get_home_path() );
			}

			$result['dirname']  = str_replace( $home_path, '', dirname( $file_path ) );
			$result['filename'] = basename( $file_path );
		}

		return $result;
	}
}
