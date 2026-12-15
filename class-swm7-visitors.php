<?php
/**
 * Data layout table and print-ready report compiling processor for SiteWatchman.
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

if ( ! class_exists( 'WP_List_Table' ) ) {
	require_once ABSPATH . 'wp-admin/includes/class-wp-list-table.php';
}

/**
 * Data management and rendering grid for the site visitors ledger.
 *
 * Extends the WordPress WP_List_Table core architecture to handle multi-tiered.
 * search query parsing, pagination offsets, custom column output, operational.
 * bulk state actions, and print-ready on-the-fly report compilation.
 *
 * @since      1.0.0
 */
class Swm7_Visitors extends \WP_List_Table {

	/**
	 * Internal runtime cache registry for tracking and sharing tab entry counters across table modules.
	 *
	 * @var array<string, int>
	 */
	private static $swm7_data;

	/**
	 * Configures the data grid engine instance and defines object label tags.
	 *
	 * Invokes the native WordPress List Table initialization setup to set structural tags
	 * for singular and plural entities while disabling native core AJAX pagination.
	 *
	 * @since 1.0.0
	 */
	public function __construct() {
		parent::__construct(
			array(
				'singular' => 'visitor',
				'plural'   => 'visitors',
				'ajax'     => false,
			)
		);
	}

	/**
	 * Registers a runtime configuration value within the internal static storage array.
	 *
	 * Commits an operational variable payload mapped to an explicit key identifier,
	 * preserving metrics for retrieval by downstream reporting view modules.
	 *
	 * @since 1.0.0
	 *
	 * @param string $name  Unique key token representing the variable state profile.
	 * @param mixed  $value Data payload to be preserved inside the execution register.
	 * @return void
	 */
	public static function swm7_set( $name, $value ) {
		self::$swm7_data[ $name ] = $value;
	}

	/**
	 * Retrieves a stored state value from the internal static memory register.
	 *
	 * Evaluates whether the requested key registry index exists, extracting the verified
	 * variable payload or returning a boolean false flag on schema mismatches.
	 *
	 * @since 1.0.0
	 *
	 * @param string $name Unique text string mapping to the target preserved variable key.
	 * @return mixed The retrieved variable value configuration pattern, or false if the key is not active.
	 */
	public static function swm7_get( $name ) {
		return ( isset( self::$swm7_data[ $name ] ) ) ? self::$swm7_data[ $name ] : false;
	}

	/**
	 * Defines the complete collection of visible schema columns and display headers for the log grid.
	 *
	 * Compiles and returns a structural layout dictionary mapping internal database field tags
	 * to localized, clean interface textual titles processed for administration header presentation.
	 *
	 * @since 1.0.0
	 * @return array<string, string> Associative array pairing database column keys with clear UI label text strings.
	 */
	public function get_columns() {
		return array(
			'cb'         => '<input type="checkbox" />',
			'id'         => 'ID',
			'uid'        => 'UID',
			'user_login' => 'Login',
			'user_role'  => 'Role',
			'time_visit' => 'Date visit',
			'user_ip'    => 'Visitor IP',
			'black_list' => 'Black list',
			'page_visit' => 'Page visit',
			'page_from'  => 'Page from',
			'info'       => 'Info',
		);
	}

	/**
	 * Dictates which data columns in the layout grid are authorized for tactical sorting.
	 *
	 * Compiles and returns a list map specifying structural ledger attributes allowed to handle
	 * ordering triggers, linking user interface column headers directly with query execution fields.
	 *
	 * @since 1.0.0
	 * @return array<string, array{0: string, 1: bool}> Array tracking sortable components mapped to their database fields.
	 */
	public function get_sortable_columns() {
		$sortable_columns = array(
			'id'         => array( 'id', true ),
			'uid'        => array( 'uid', true ),
			'user_login' => array( 'user_login', true ),
			'user_role'  => array( 'user_role', true ),
			'time_visit' => array( 'time_visit', true ),
			'user_ip'    => array( 'user_ip', true ),
			'page_visit' => array( 'page_visit', true ),
			'page_from'  => array( 'page_from', true ),
		);
		return $sortable_columns;
	}

	/**
	 * Prepares database telemetry logs, handles filters, and configures pagination limits.
	 *
	 * Executes critical infrastructure security validations, enforces bulk state transitions,
	 * runs multi-tier aggregate counts across tab taxonomies to cache total records, computes strict
	 * pagination window offsets, and populates the items container array before data rendering.
	 *
	 * @since 1.0.0
	 * @see Swm7_Visitors::swm7_make_where_query()
	 * @see Swm7_Visitors::process_bulk_action()
	 * @see Swm7_Visitors::swm7_visit_get_data()
	 * @see \WP_List_Table::set_pagination_args()
	 *
	 * @return void
	 */
	public function prepare_items() {
		global $wpdb;

		$is_user_action = isset( $_REQUEST['filter_level1_role'] )
			|| isset( $_REQUEST['filter_level1_time'] )
			|| isset( $_REQUEST['filter_level1_country'] )
			|| isset( $_REQUEST['filter_level1_search'] )
			|| isset( $_REQUEST['filter_level2_visit'] )
			|| isset( $_REQUEST['orderby'] )
			|| isset( $_REQUEST['paged'] )
			|| ( isset( $_REQUEST['action'] ) && '-1' !== $_REQUEST['action'] );

		if ( $is_user_action ) {
			if ( ! isset( $_REQUEST['swm7_nonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_REQUEST['swm7_nonce'] ) ), 'swm7_nonce' ) ) {
				wp_die( 'Security check failed.' );
			}
		}

		$this->process_bulk_action();

		// 1. We obtain a guaranteed WHERE clause and arguments.
		$where_data   = $this->swm7_make_where_query();
		$where_string = $where_data['query_string'];
		$where_args   = $where_data['args'];

		// 2. Determine the currently active tab (2nd-level filter)
		$current_filter = isset( $_REQUEST['filter_level2_visit'] ) ? sanitize_key( wp_unslash( $_REQUEST['filter_level2_visit'] ) ) : 'all';

		// --- 1. For the "All" tab---
		$swm7_inline_clauses = array();
		$swm7_inline_args    = array();

		$_req_role    = isset( $_REQUEST['filter_level1_role'] ) ? sanitize_key( wp_unslash( $_REQUEST['filter_level1_role'] ) ) : '';
		$_req_time    = isset( $_REQUEST['filter_level1_time'] ) ? sanitize_key( wp_unslash( $_REQUEST['filter_level1_time'] ) ) : '';
		$_req_country = isset( $_REQUEST['filter_level1_country'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['filter_level1_country'] ) ) : '';
		$_req_search  = isset( $_REQUEST['filter_level1_search'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['filter_level1_search'] ) ) : '';

		if ( 'all roles' === strtolower( $_req_role ) ) {
			$_req_role = '';
		}
		if ( 'all months' === strtolower( $_req_time ) ) {
			$_req_time = '';
		}
		if ( 'all countries' === strtolower( $_req_country ) ) {
			$_req_country = '';
		}

		// Filter by role.
		if ( ! empty( $_req_role ) ) {
			$role_clean = sanitize_key( $_req_role );
			if ( '0' === $role_clean || 0 === $role_clean ) {
				$swm7_inline_clauses[] = 'uid = 0 AND user_role LIKE %s';
				$swm7_inline_args[]    = $role_clean;
			} else {
				$swm7_inline_clauses[] = 'user_role LIKE %s';
				$swm7_inline_args[]    = $role_clean;
			}
		} else {
			$swm7_inline_clauses[] = 'user_role LIKE %s';
			$swm7_inline_args[]    = '%';
		}

		// Filter by date/month.
		if ( ! empty( $_req_time ) && strlen( $_req_time ) >= 6 ) {
			$year  = absint( substr( $_req_time, 0, 4 ) );
			$month = absint( substr( $_req_time, -2 ) );
			if ( $year > 0 && $month > 0 ) {
				$swm7_inline_clauses[] = 'YEAR(time_visit) = %d AND MONTH(time_visit) = %d';
				$swm7_inline_args[]    = $year;
				$swm7_inline_args[]    = $month;
			}
		} else {
			$swm7_inline_clauses[] = 'time_visit LIKE %s';
			$swm7_inline_args[]    = '%';
		}

		// Filter by country.
		if ( ! empty( $_req_country ) ) {
			$swm7_inline_clauses[] = 'user_ip LIKE %s';
			$swm7_inline_args[]    = '%<br>' . $wpdb->esc_like( $_req_country ) . '<br>%';
		} else {
			$swm7_inline_clauses[] = 'user_ip LIKE %s';
			$swm7_inline_args[]    = '%';
		}

		// Filter by login or ip.
		if ( ! empty( $_req_search ) ) {
			$swm7_inline_clauses[] = '(user_login LIKE %s OR user_ip LIKE %s)';
			$search_wildcard       = '%' . $wpdb->esc_like( $_req_search ) . '%';
			$swm7_inline_args[]    = $search_wildcard;
			$swm7_inline_args[]    = $search_wildcard;
		} else {
			$swm7_inline_clauses[] = '(user_login LIKE %s OR user_ip LIKE %s)';
			$swm7_inline_args[]    = '%';
			$swm7_inline_args[]    = '%';
		}

		// We assemble the final security template.
		$swm7_inline_where = ' WHERE ' . implode( ' AND ', $swm7_inline_clauses );

		// Статус: all.
		$req_role    = isset( $_REQUEST['filter_level1_role'] ) ? sanitize_key( wp_unslash( $_REQUEST['filter_level1_role'] ) ) : '';
		$req_time    = isset( $_REQUEST['filter_level1_time'] ) ? sanitize_key( wp_unslash( $_REQUEST['filter_level1_time'] ) ) : '';
		$req_country = isset( $_REQUEST['filter_level1_country'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['filter_level1_country'] ) ) : '';
		$req_search  = isset( $_REQUEST['filter_level1_search'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['filter_level1_search'] ) ) : '';

		// 2. We are removing the select placeholders.
		if ( 'all roles' === strtolower( $req_role ) ) {
			$req_role = '';
		}
		if ( 'all months' === strtolower( $req_time ) ) {
			$req_time = '';
		}
		if ( 'all countries' === strtolower( $req_country ) ) {
			$req_country = '';
		}

		// 3.Constructing safe, flat parameters for SQL. If the filter is empty, we substitute '%' (select all).
		$sql_role    = ! empty( $req_role ) ? $req_role : '%';
		$sql_country = ! empty( $req_country ) ? '%<br>' . $wpdb->esc_like( $req_country ) . '<br>%' : '%';
		$sql_search  = ! empty( $req_search ) ? '%' . $wpdb->esc_like( $req_search ) . '%' : '%';

		// Special condition for dates: if the year and month are not selected, we mask the value using a LIKE placeholder.
		$is_time_filtered = ( ! empty( $req_time ) && strlen( $req_time ) >= 6 );
		$sql_year         = $is_time_filtered ? absint( substr( $req_time, 0, 4 ) ) : 0;
		$sql_month        = $is_time_filtered ? absint( substr( $req_time, -2 ) ) : 0;

		// We construct a strictly monolithic query structure depending on whether we are filtering by date.
		if ( $is_time_filtered ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$all = (int) $wpdb->get_var(
				$wpdb->prepare(
					"SELECT COUNT(*) FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND YEAR(time_visit) = %d AND MONTH(time_visit) = %d AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s)",
					$sql_role,
					$sql_year,
					$sql_month,
					$sql_country,
					$sql_search,
					$sql_search
				)
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$all = (int) $wpdb->get_var(
				$wpdb->prepare(
					"SELECT COUNT(*) FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND time_visit LIKE %s AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s)",
					$sql_role,
					'%',
					$sql_country,
					$sql_search,
					$sql_search
				)
			);
		}

		// Статус: unlogged.
		if ( $is_time_filtered ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$unlogged = (int) $wpdb->get_var(
				$wpdb->prepare(
					"SELECT COUNT(*) FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND YEAR(time_visit) = %d AND MONTH(time_visit) = %d AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s) AND `status` = %s",
					$sql_role,
					$sql_year,
					$sql_month,
					$sql_country,
					$sql_search,
					$sql_search,
					'unlogged'
				)
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$unlogged = (int) $wpdb->get_var(
				$wpdb->prepare(
					"SELECT COUNT(*) FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND time_visit LIKE %s AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s) AND `status` = %s",
					$sql_role,
					'%',
					$sql_country,
					$sql_search,
					$sql_search,
					'unlogged'
				)
			);
		}

		// Статус: success.
		if ( $is_time_filtered ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$success = (int) $wpdb->get_var(
				$wpdb->prepare(
					"SELECT COUNT(*) FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND YEAR(time_visit) = %d AND MONTH(time_visit) = %d AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s) AND `status` = %s",
					$sql_role,
					$sql_year,
					$sql_month,
					$sql_country,
					$sql_search,
					$sql_search,
					'success'
				)
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$success = (int) $wpdb->get_var(
				$wpdb->prepare(
					"SELECT COUNT(*) FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND time_visit LIKE %s AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s) AND `status` = %s",
					$sql_role,
					'%',
					$sql_country,
					$sql_search,
					$sql_search,
					'success'
				)
			);
		}

		// Статус: failed.
		if ( $is_time_filtered ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$failed = (int) $wpdb->get_var(
				$wpdb->prepare(
					"SELECT COUNT(*) FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND YEAR(time_visit) = %d AND MONTH(time_visit) = %d AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s) AND `status` = %s",
					$sql_role,
					$sql_year,
					$sql_month,
					$sql_country,
					$sql_search,
					$sql_search,
					'failed'
				)
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$failed = (int) $wpdb->get_var(
				$wpdb->prepare(
					"SELECT COUNT(*) FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND time_visit LIKE %s AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s) AND `status` = %s",
					$sql_role,
					'%',
					$sql_country,
					$sql_search,
					$sql_search,
					'failed'
				)
			);
		}

		// Статус: robot.
		if ( $is_time_filtered ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$robots = (int) $wpdb->get_var(
				$wpdb->prepare(
					"SELECT COUNT(*) FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND YEAR(time_visit) = %d AND MONTH(time_visit) = %d AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s) AND `status` = %s",
					$sql_role,
					$sql_year,
					$sql_month,
					$sql_country,
					$sql_search,
					$sql_search,
					'robot'
				)
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$robots = (int) $wpdb->get_var(
				$wpdb->prepare(
					"SELECT COUNT(*) FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND time_visit LIKE %s AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s) AND `status` = %s",
					$sql_role,
					'%',
					$sql_country,
					$sql_search,
					$sql_search,
					'robot'
				)
			);
		}

		// --- 3. For the blacklist ---
		if ( $is_time_filtered ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$blacklist = (int) $wpdb->get_var(
				$wpdb->prepare(
					"SELECT COUNT(*) FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND YEAR(time_visit) = %d AND MONTH(time_visit) = %d AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s) AND `black_list` <> ''",
					$sql_role,
					$sql_year,
					$sql_month,
					$sql_country,
					$sql_search,
					$sql_search
				)
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$blacklist = (int) $wpdb->get_var(
				$wpdb->prepare(
					"SELECT COUNT(*) FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND time_visit LIKE %s AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s) AND `black_list` <> ''",
					$sql_role,
					'%',
					$sql_country,
					$sql_search,
					$sql_search
				)
			);
		}

		// Select the correct total number of items for the current tab's pagination.
		switch ( $current_filter ) {
			case 'unlogged':
				$total_items = $unlogged;
				break;
			case 'success':
				$total_items = $success;
				break;
			case 'failed':
				$total_items = $failed;
				break;
			case 'robots':
				$total_items = $robots;
				break;
			case 'blacklist':
				$total_items = $blacklist;
				break;
			case 'all':
			default:
				$total_items = $all;
				break;
		}

		// We store the current figures for displaying quantities in the HTML tabs.
		$this->swm7_set( 'allTotal', $all );
		$this->swm7_set( 'successTotal', $success );
		$this->swm7_set( 'failedTotal', $failed );
		$this->swm7_set( 'visitsTotal', $unlogged );
		$this->swm7_set( 'robotsTotal', $robots );
		$this->swm7_set( 'blacklistTotal', $blacklist );

		// 4. Configuring display limits (number of items per page).
		$per_page = get_user_option( 'swm7_visitors_per_page' );
		if ( false === $per_page || $per_page <= 0 ) {
			$per_page = 10;
		}

		$current_page = isset( $_REQUEST['paged'] ) ? absint( $_REQUEST['paged'] ) : 0;
		if ( $current_page <= 0 ) {
			$current_page = $this->get_pagenum();
		}

		$total_pages = ( $total_items > 0 ) ? ceil( $total_items / $per_page ) : 1;
		if ( $current_page > $total_pages ) {
			$current_page = $total_pages;
		}

		// Calculate the correct offset based on verified page.
		$offset = $per_page * ( $current_page - 1 );

		// 5. Initializing table headers.
		$screen = get_current_screen();
		$hidden = array();

		if ( $screen ) {
			$hidden = get_hidden_columns( $screen );

			if ( empty( $hidden ) ) {
				$user_id      = get_current_user_id();
				$meta_key     = 'manage' . $screen->id . 'columnshidden';
				$saved_hidden = get_user_meta( $user_id, $meta_key, true );
				if ( is_array( $saved_hidden ) ) {
					$hidden = $saved_hidden;
				}
			}
		}

		$columns               = $this->get_columns();
		$sortable              = $this->get_sortable_columns();
		$this->_column_headers = array( $columns, $hidden, $sortable );

		// 6. Processing sorting parameters.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$orderby = isset( $_REQUEST['orderby'] ) ? sanitize_key( wp_unslash( $_REQUEST['orderby'] ) ) : 'id';
		if ( empty( $orderby ) ) {
			$orderby = 'id';
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$_order = isset( $_REQUEST['order'] ) ? sanitize_key( wp_unslash( $_REQUEST['order'] ) ) : 'desc';
		$order  = ( 'asc' === strtolower( $_order ) ) ? 'asc' : 'desc';

		// 7. We obtain filtered data specifically for the current page.
		$this->items = $this->swm7_visit_get_data( $orderby, $order, $per_page, $offset, $where_args );

		// 8. Passing the correct arguments to the WordPress paginator
		$this->set_pagination_args(
			array(
				'total_items' => $total_items,
				'per_page'    => $per_page,
				'total_pages' => ( $total_items > 0 ) ? ceil( $total_items / $per_page ) : 1,
			)
		);
	}

	/**
	 * Compiles a sanitized SQL WHERE query block and maps corresponding parameters.
	 *
	 * Intercepts incoming multi-tier operational filter request parameters, updates the persistent
	 * state cache for reporting lookup metrics, and structures a safe query string complete with
	 * secure sanitization placeholders alongside a flat indexed array of isolated values.
	 *
	 * @since 1.0.0
	 * @see update_option
	 * @see \wpdb::prepare()
	 *
	 * @return array{query_string: string, args: array<int, mixed>} Schema layout array pairing the template string with its dynamic arguments.
	 */
	public static function swm7_make_where_query() {
		global $wpdb;

		$where_clauses = array();
		$where_args    = array();

		// 1. We read parameters from the universal $_REQUEST (supporting both GET and AJAX-POST).
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$_req_role = isset( $_REQUEST['filter_level1_role'] ) ? sanitize_key( wp_unslash( $_REQUEST['filter_level1_role'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$_req_time = isset( $_REQUEST['filter_level1_time'] ) ? sanitize_key( wp_unslash( $_REQUEST['filter_level1_time'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$_req_country = isset( $_REQUEST['filter_level1_country'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['filter_level1_country'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$_req_search = isset( $_REQUEST['filter_level1_search'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['filter_level1_search'] ) ) : '';

		// for statistic.
		$filter_level1 = array();

		$filter_level1['filter_level1_role']    = $_req_role;
		$filter_level1['filter_level1_time']    = $_req_time;
		$filter_level1['filter_level1_country'] = $_req_country;
		$filter_level1['filter_level1_search']  = $_req_search;
		update_option( 'swm7_filter_level1', $filter_level1 );

		// 2. We reset the default text placeholders for the select elements.
		if ( 'all roles' === strtolower( $_req_role ) ) {
			$_req_role = '';
		}
		if ( 'all months' === strtolower( $_req_time ) ) {
			$_req_time = '';
		}
		if ( 'all countries' === strtolower( $_req_country ) ) {
			$_req_country = '';
		}

		// 3. Condition for the ROLE filter.
		if ( ! empty( $_req_role ) ) {
			$role_clean = sanitize_key( $_req_role );
			if ( '0' === $role_clean || 0 === $role_clean ) {
				$where_clauses['filter_level1_role'] = 'uid <> 0 AND user_role LIKE %s';
				$where_args[]                        = $role_clean;
			} else {
				$where_clauses['filter_level1_role'] = 'user_role LIKE %s';
				$where_args[]                        = $role_clean;
			}
		} else {
			$where_clauses['filter_level1_role'] = 'user_role LIKE %s';
			$where_args[]                        = '%';
		}

		// 4. Condition for the TIME filter.
		if ( ! empty( $_req_time ) && strlen( $_req_time ) >= 6 ) {
			$year  = absint( substr( $_req_time, 0, 4 ) );
			$month = absint( substr( $_req_time, -2 ) );
			if ( $year > 0 && $month > 0 ) {
				$where_clauses['filter_level1_time'] = 'YEAR(time_visit) = %d AND MONTH(time_visit) = %d';
				$where_args[]                        = $year;
				$where_args[]                        = $month;
			}
		} else {
			$where_clauses['filter_level1_time'] = 'time_visit LIKE %s';
			$where_args[]                        = '%';
		}

		// 5. Condition for the COUNTRY filter.
		if ( ! empty( $_req_country ) ) {
			$where_clauses['filter_level1_country'] = 'user_ip LIKE %s';
			$where_args[]                           = '%<br>' . $wpdb->esc_like( $_req_country ) . '<br>%';
		} else {
			$where_clauses['filter_level1_country'] = 'user_ip LIKE %s';
			$where_args[]                           = '%';
		}

		// 6. Condition for live search (search by login or IP).
		if ( ! empty( $_req_search ) ) {
			$where_clauses['filter_login_ip'] = '(user_login LIKE %s OR user_ip LIKE %s)';
			$search_wildcard                  = '%' . $wpdb->esc_like( $_req_search ) . '%';
			$where_args[]                     = $search_wildcard;
			$where_args[]                     = $search_wildcard;
		} else {
			$where_clauses['filter_login_ip'] = '(user_login LIKE %s OR user_ip LIKE %s)';
			$where_args[]                     = '%';
			$where_args[]                     = '%';
		}

		// We join all conditions using AND. The string is guaranteed to contain placeholders.
		$query_string = ' WHERE ' . implode( ' AND ', $where_clauses );

		return array(
			'query_string' => $query_string,
			'args'         => $where_args,
		);
	}

	/**
	 * Pulls filtered log entry sets from the database matching execution constraints.
	 *
	 * Blends primary first-tier filters with context status arrays, runs validation metrics
	 * using an explicit whitelist on sorting keys to prevent database path injection, appends
	 * limit and offset boundaries, and extracts clean record rows via the preparation sub-engine.
	 *
	 * @since 1.0.0
	 * @see Swm7_Visitors::swm7_make_where_query()
	 * @see \wpdb::get_results()
	 *
	 * @param string|bool $orderby    The structural column key assigned to handle query ordering layouts.
	 * @param string|bool $order      Sorting direction argument, strictly checked against asc or desc tokens.
	 * @param int         $limit      Maximum capacity threshold representing items per page.
	 * @param int         $offset     Numerical dataset cursor index allocated for query window skipping.
	 * @param array       $where_args Safeguard dynamic array containing filtered query parameter blocks.
	 * @return array<int, array<string, mixed>> Monolithic array containing fetched row dictionary assets.
	 */
	private function swm7_visit_get_data( $orderby = false, $order = false, $limit = 0, $offset = 0, $where_args = array() ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$_result = isset( $_REQUEST['filter_level2_visit'] ) ? sanitize_key( wp_unslash( $_REQUEST['filter_level2_visit'] ) ) : 'all';

		global $wpdb;

		// 1. We obtain the basic structure of the first-level query.
		$where_data   = $this->swm7_make_where_query();
		$query_string = $where_data['query_string'];
		$base_args    = $where_data['args'];

		// If, for some reason, an empty array of arguments is passed from the outside, we use an internal one as a safeguard.
		if ( empty( $where_args ) ) {
			$where_args = $base_args;
		}

		// 2. Дополнительные фильтры 2-го уровня (вкладки статусов).
		$level2_clauses = array();
		switch ( $_result ) {
			case '':
			case 'all':
				$level2_clauses[] = '`status` IS NOT NULL AND LENGTH(`status`) > 0';
				break;
			case 'unlogged':
				$level2_clauses[] = "`status` = 'unlogged'";
				break;
			case 'success':
				$level2_clauses[] = "`status` = 'success'";
				break;
			case 'failed':
				$level2_clauses[] = "`status` = 'failed'";
				break;
			case 'robots':
				$level2_clauses[] = "`status` = 'robot'";
				break;
			case 'blacklist':
				$level2_clauses[] = "black_list <> ''";
				break;
		}

		// Since $query_string is guaranteed to start with " WHERE ... ",
		// New second-level conditions are appended to the general SQL query using AND.
		$final_where = $query_string;
		if ( ! empty( $level2_clauses ) ) {
			$final_where .= ' AND ' . implode( ' AND ', $level2_clauses );
		}

		// 3. Validation of sorting parameters.
		$orderby = ( ! isset( $orderby ) || '' === $orderby ) ? 'time_visit' : $orderby;
		$order   = ( ! isset( $order ) || '' === $order ) ? 'DESC' : $order;

		// Sorting direction validation (allowlist).
		$order = ( 'asc' === strtolower( $order ) ) ? 'ASC' : 'DESC';

		// Column validation (allowlist) to prevent injection via ORDER BY.
		if ( ! in_array( $orderby, array( 'id', 'uid', 'user_login', 'user_role', 'time_visit', 'user_ip', 'page_visit', 'page_from' ), true ) ) {
			$orderby = 'time_visit';
		}

		// 4. Formulating arguments.
		$final_args   = $where_args;
		$final_args[] = absint( $limit );
		$final_args[] = absint( $offset );

		// 5. Assembling the correct template.
		$raw_sql = 'SELECT * FROM ' . $wpdb->prefix . 'swm7_visitors ' . $final_where . ' ORDER BY ' . $orderby . ' ' . $order . ' LIMIT %d OFFSET %d';

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber

		/**
		 * Bypass strict static analysis for a complex, safely pre-validated dynamic SQL query structure.
		 *
		 * @psalm-suppress All
		 * @phpstan-ignore-next-line
		 */
		$results = $wpdb->get_results(
			$wpdb->prepare( (string) $raw_sql, $final_args ),
			'ARRAY_A'
		);
		// phpcs:enable

		return $results;
	}

	/**
	 * Renders a fallback fallback informational notice when the requested data ledger is empty.
	 *
	 * Evaluates the current operational state of the live search filter to output either
	 * a generic missing item block or an explicitly escaped contextual search string string.
	 *
	 * @since 1.0.0
	 * @see get_option
	 * @return void
	 */
	public function no_items() {
		$filter_data = get_option( 'swm7_filter_level1' );
		$prm_search  = isset( $filter_data['filter_level1_search'] ) ? trim( $filter_data['filter_level1_search'] ) : '';

		if ( '' === $prm_search ) {
			echo 'No items found.';
		} else {
			echo wp_kses(
				'No results were found for this filter value: <b>' . esc_html( $prm_search ) . '</b>',
				array( 'b' => array() )
			);
		}
	}

	/**
	 * Manages default string compilation and sanitization for table cell layouts.
	 *
	 * Intercepts general column rendering sequences, evaluates active display mode triggers
	 * (list summaries vs full excerpts) to dynamically truncate lengthy text elements like
	 * URLs or agent payloads to safe thresholds, and returns filtered content blocks.
	 *
	 * @since 1.0.0
	 * @see wp_kses
	 *
	 * @param array<string, mixed> $item        Comprehensive array layout containing structural data for the current database row.
	 * @param string               $column_name Unique semantic key identifier of the targeted table column.
	 * @return string|int Rendered text payload or integer value safely processed for column cell display.
	 */
	public function column_default( $item, $column_name ) {

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$_mode = isset( $_REQUEST['mode'] ) ? sanitize_key( wp_unslash( $_REQUEST['mode'] ) ) : 'list';

		switch ( $column_name ) {
			case 'id':
			case 'uid':
			case 'time_visit':
			case 'user_login':
			case 'user_role':
				return esc_html( $item[ $column_name ] );
			case 'page_visit':
			case 'page_from':
			case 'info':
				$data   = rawurldecode( $item[ $column_name ] );
				$output = ( isset( $_mode ) && 'excerpt' === $_mode ) ? $data : substr( $data, 0, 115 ) . '...';
				return wp_kses(
					$output,
					array(
						'span' => array( 'style' => true ),
						'br'   => array(),
					)
				);
			default:
				return $item[ $column_name ];
		}
	}

	/**
	 * Renders the structural checkbox element for bulk entry selection rows.
	 *
	 * Compiles and returns a native raw HTML checkbox markup injecting the current
	 * record row identifier into the bulk selection array container for batch operations.
	 *
	 * @since 1.0.0
	 *
	 * @param array<string, mixed> $item Comprehensive dataset dictionary representing the current row asset.
	 * @return string Rendered safe input checkbox HTML layout structure.
	 */
	public function column_cb( $item ) {
		return sprintf( '<input type="checkbox" name="bulk_ids[]" value="%d" />', absint( $item['id'] ) );
	}

	/**
	 * Generates the user identity layout including avatar elements for the login column cell.
	 *
	 * Evaluates user profile identifiers, fetches native WordPress profile images via the avatar subsystem
	 * for authorized accounts, wraps text payloads in inline styling structures to prevent word breaks,
	 * and returns the processed cell layout.
	 *
	 * @since 1.0.0
	 * @see get_avatar
	 *
	 * @param array<string, mixed> $item Comprehensive database entity dictionary mapping the active row.
	 * @return string Rendered safe HTML identity presentation payload.
	 */
	public function column_user_login( $item ) {
		$user_login = ! empty( $item['user_login'] ) ? esc_html( $item['user_login'] ) : '—';

		// Если есть ID пользователя, добавляем аватар сверху.
		if ( ! empty( $item['uid'] ) ) {
			$avatar = get_avatar( $item['uid'], 30 );
			if ( $avatar ) {
				$user_login = $avatar . '<br>' . $user_login;
			}
		}
		return '<span style="display: inline-block; word-break: break-word;">' . $user_login . '</span>';
	}

	/**
	 * Renders the visit timestamp cell augmented with dual-source geographic metadata and row action links.
	 *
	 * Formats the primary access date string, embeds conditional coordinate blocks extracted from both
	 * provider GeoIP lookups and high-precision browser GPS components, compiles the inline service action
	 * parameters for detail popups, and returns an explicitly filtered HTML block.
	 *
	 * @since 1.0.0
	 * @see \WP_List_Table::row_actions()
	 * @see wp_kses
	 *
	 * @param array<string, mixed>|object $item Comprehensive dataset container representing the active row properties.
	 * @return string Verified HTML layout pairing the visit timestamp with geographical markers and row actions.
	 */
	public function column_time_visit( $item ) {
		$item_id    = is_array( $item ) ? $item['id'] : $item->id;
		$visit_date = is_array( $item ) ? $item['time_visit'] : $item->time_visit;

		// Формируем row-actions для вызова модального окна.
		$actions = array(
			'visit_details' => sprintf(
				'<a href="#" class="swm-service-btn" data-service="visit_details" data-id="%d">%s</a>',
				intval( $item_id ),
				'Details'
			),
		);

		$geo_meta = '';

		// 1. Provider coordinates (GeoIP).
		if ( ! empty( $item['provider_lat'] ) && ! empty( $item['provider_lon'] ) ) {
			$geo_meta .= sprintf(
				'<br><span style="color:#666; font-size:12px;" title="Provider">Lat:%f, Lon:%f</span>',
				floatval( $item['provider_lat'] ),
				floatval( $item['provider_lon'] )
			);
		}

		// 2. User coordinates (GPS).
		if ( ! empty( $item['user_lat'] ) && ! empty( $item['user_lon'] ) ) {
			$geo_meta .= sprintf(
				'<br><span style="color:#2271b1;font-size:12px;" title="GPS">Lat:%f, Lon:%f</span>',
				floatval( $item['user_lat'] ),
				floatval( $item['user_lon'] )
			);
		}

		$output = sprintf(
			'%1$s%2$s %3$s',
			esc_html( $visit_date ),
			$geo_meta,
			$this->row_actions( $actions )
		);

		return wp_kses(
			$output,
			array(
				'div'  => array( 'class' => true ),
				'br'   => array(),
				'span' => array(
					'class' => true,
					'style' => true,
					'title' => true,
				),
				'a'    => array(
					'href'         => true,
					'class'        => true,
					'data-service' => true,
					'data-id'      => true,
				),
			)
		);
	}

	/**
	 * Parses dynamic host records to render the visitor IP string augmented with national flag graphics.
	 *
	 * Tokenizes the raw user_ip database string using delimiter elements, isolates the two-character ISO
	 * country code, evaluates system asset directory structures to compute exact flag image file URLs,
	 * and compiles a comprehensive connection cell layout appending provider metadata rows.
	 *
	 * @since 1.0.0
	 * @see plugins_url
	 *
	 * @param array<string, mixed> $item Comprehensive database row asset container.
	 * @return string Structured connection metadata string formatted for column presentation.
	 */
	public function column_user_ip( $item ) {
		// Safely retrieve the IP value and convert it to a string.
		$raw_ip = isset( $item['user_ip'] ) ? (string) $item['user_ip'] : '';

		// If the field is completely empty, we return an empty string.
		if ( trim( $raw_ip ) === '' ) {
			return '—';
		}

		// Split the string by the <br> tag.
		$arr = explode( '<br>', $raw_ip );

		$ip_address   = isset( $arr[0] ) ? $arr[0] : '';
		$second_part  = isset( $arr[1] ) ? trim( $arr[1] ) : '';
		$country_code = ( strlen( $second_part ) === 2 ) ? strtoupper( $second_part ) : '';

		// Collect additional geodata strings (city, region), if available.
		$sub_str2 = ( isset( $arr[2] ) ) ? '<br>' . $arr[2] : '';
		$sub_str3 = ( isset( $arr[3] ) ) ? '<br>' . $arr[3] : '';
		$sub_str4 = ( isset( $arr[4] ) ) ? '<br>' . $arr[4] : '';

		if ( '' !== $country_code ) {
			$path_flag = plugins_url( '/images/flags/', __FILE__ ) . $country_code . '.gif';
			$flag      = ' <img src="' . esc_url( $path_flag ) . '" alt="' . esc_attr( $country_code ) . '" style="vertical-align: middle; margin-left: 5px;">';
			$str       = $ip_address . '<br>' . $country_code . $flag . $sub_str2 . $sub_str3 . $sub_str4;
		} else {
			// If it is not a country code, but rather a WHOIS status/error (or if it is empty), we output it as is.
			$str = $ip_address . ( '' !== $second_part ? '<br>' . $second_part : '' ) . $sub_str2 . $sub_str3 . $sub_str4;
		}

		return wp_kses(
			$str,
			array(
				'br'   => array(),
				'span' => array( 'style' => true ),
				'img'  => array(
					'src'   => true,
					'alt'   => true,
					'style' => true,
				),
			)
		);
	}

	/**
	 * Decompiles serialized ban profiles to render the blacklist cell alongside editor row actions.
	 *
	 * Decodes stringified JSON exclusion matrices (ban timelines, triggers), runs regex routines
	 * in list mode to truncate technical reason strings down to primary boundaries, establishes
	 * the core context trigger links for modal ban management, and outputs an explicitly filtered HTML block.
	 *
	 * @since 1.0.0
	 * @see json_decode
	 * @see \WP_List_Table::row_actions()
	 * @see wp_kses
	 *
	 * @param array<string, mixed>|object $item System data registry tracking the active row fields.
	 * @return string Verified HTML layout compiling ban metrics, thresholds, and operational action links.
	 */
	public function column_black_list( $item ) {
		// 1. We retrieve the ID and the current value of the cell (JSON string).
		$item_id       = is_array( $item ) ? $item['id'] : $item->id;
		$current_value = is_array( $item ) ? $item['black_list'] : $item->black_list;

		// 2. We are removing the direct referral URL.
		$actions = array(
			'blacklist' => sprintf(
				'<a href="#" class="swm-service-btn" data-service="blacklist" data-id="%d">%s</a>',
				intval( $item_id ),
				'Edit'
			),
		);

		// 4. Construct the cell's text content based on JSON.
		if ( empty( $current_value ) ) {
			$cell_text = '';
		} else {
			$blacklist_data = json_decode( $current_value, true );

			if ( ! is_array( $blacklist_data ) ) {
				$cell_text = esc_html( $current_value );
			} else {
				$ban_msg = $blacklist_data['ban_message'] ?? '';

				// phpcs:ignore WordPress.Security.NonceVerification.Recommended
				$_mode = isset( $_REQUEST['mode'] ) ? sanitize_key( wp_unslash( $_REQUEST['mode'] ) ) : 'list';
				if ( 'list' === $_mode && ! empty( $ban_msg ) ) {

					$colon_pos = mb_strpos( $ban_msg, ':' );

					if ( false !== $colon_pos ) {
						$ban_msg = mb_substr( $ban_msg, 0, $colon_pos + 1 );
					}
				}

				$cell_text = sprintf(
					'<strong>Start:</strong> %1$s<br><strong>End:</strong> %2$s<br><strong>Msg:</strong> %3$s',
					esc_html( $blacklist_data['ban_start_date'] ?? '' ),
					esc_html( $blacklist_data['ban_end_date'] ?? '' ),
					esc_html( $ban_msg )
				);
			}
		}

		// 5. We restore the standard cell text and the blue "Edit" link.
		$output = sprintf(
			'%1$s %2$s',
			$cell_text,
			$this->row_actions( $actions )
		);

		return wp_kses(
			$output,
			array(
				'strong' => array(),
				'br'     => array(),
				'div'    => array( 'class' => true ),
				'span'   => array( 'class' => true ),
				'a'      => array(
					'href'         => true,
					'class'        => true,
					'data-service' => true,
					'data-id'      => true,
				),
			)
		);
	}

	/**
	 * Deploys extended navigation toolbars including multi-tier taxonomy radio tabs and service action layouts.
	 *
	 * Intercepts structural navigation hooks; on 'top', enforces strict CSRF token evaluations to render
	 * horizontal status filter controls augmented with dynamic real-time entity counters; on 'bottom',
	 * injects a standardized sequence of core maintenance service inputs, evaluating error flags to apply
	 * volatile layout adjustments.
	 *
	 * @since 1.0.0
	 * @see wp_verify_nonce
	 * @see swm7_check_debug_log
	 *
	 * @param string $which The architectural position code string specifying toolbar rendering ('top' or 'bottom').
	 * @return void
	 */
	public function extra_tablenav( $which ) {
		if ( 'top' === $which ) {

			// 1. We check the general nonce before reading the custom filter from $_REQUEST.
			$_swm7_nonce   = isset( $_REQUEST['swm7_nonce'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['swm7_nonce'] ) ) : '';
			$_level2_visit = isset( $_REQUEST['filter_level2_visit'] ) ? sanitize_key( wp_unslash( $_REQUEST['filter_level2_visit'] ) ) : '';

			if ( ! empty( $_swm7_nonce ) && wp_verify_nonce( $_swm7_nonce, 'swm7_nonce' ) ) {
				$current_filter = ! empty( $_level2_visit ) ? $_level2_visit : 'all';
			} else {
				// If the nonce is missing (for example, when the page is first opened), we set a default value.
				$current_filter = 'all';
			}

			?>
			<input class="radio-level2" id="radio-1" name="filter_level2_visit" type="radio" value="all" <?php checked( $current_filter, 'all' ); ?>>
			<label class="radio" for="radio-1"><?php echo esc_html( 'All Visits' ); ?> (<?php echo esc_html( $this->swm7_get( 'allTotal' ) ); ?>)</label>

			<input class="radio-level2" id="radio-2" name="filter_level2_visit" type="radio" value="unlogged" <?php checked( $current_filter, 'unlogged' ); ?>>
			<label class="radio" for="radio-2"><?php echo esc_html( 'Unlogged' ); ?> (<?php echo esc_html( $this->swm7_get( 'visitsTotal' ) ); ?>)</label>

			<input class="radio-level2" id="radio-3" name="filter_level2_visit" type="radio" value="success" <?php checked( $current_filter, 'success' ); ?>>
			<label class="radio" for="radio-3"><?php echo esc_html( 'Success' ); ?> (<?php echo esc_html( $this->swm7_get( 'successTotal' ) ); ?>)</label>

			<input class="radio-level2" id="radio-4" name="filter_level2_visit" type="radio" value="failed" <?php checked( $current_filter, 'failed' ); ?>>
			<label class="radio" for="radio-4"><?php echo esc_html( 'Failed' ); ?> (<?php echo esc_html( $this->swm7_get( 'failedTotal' ) ); ?>)</label>

			<input class="radio-level2" id="radio-5" name="filter_level2_visit" type="radio" value="robots" <?php checked( $current_filter, 'robots' ); ?>>
			<label class="radio" for="radio-5"><?php echo esc_html( 'Robots' ); ?> (<?php echo esc_html( $this->swm7_get( 'robotsTotal' ) ); ?>)</label>

			<input class="radio-level2" id="radio-6" name="filter_level2_visit" type="radio" value="blacklist" <?php checked( $current_filter, 'blacklist' ); ?>>
			<label class="radio" for="radio-6"><?php echo esc_html( 'Black list' ); ?> (<?php echo esc_html( $this->swm7_get( 'blacklistTotal' ) ); ?>)</label>
			<?php
		}

		// View switcher (Compact/Extended).
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$_mode = isset( $_REQUEST['mode'] ) ? sanitize_key( wp_unslash( $_REQUEST['mode'] ) ) : 'list';
		$mode  = $_mode ? $_mode : 'list';
		$this->view_switcher( $mode );

		if ( 'bottom' === $which ) {
			// We keep only the 'blinking' class if the log is not empty.
			$class_button = ( swm7_check_debug_log() ) ? 'blinking' : '';
			?>
			<div id="btns_service_container" style="display: inline-block;">
				<input type="button" value="index" id="btn_service1" class="swm-service-btn" name="btns_service" title="<?php echo esc_attr( 'index.php of site' ); ?>" style="width:75px;">
				<input type="button" value="robots" id="btn_service2" class="swm-service-btn" name="btns_service" title="<?php echo esc_attr( 'robots.txt of site' ); ?>" style="width:75px;">
				<input type="button" value="htaccess" id="btn_service3" class="swm-service-btn" name="btns_service" title="<?php echo esc_attr( '.htaccess of site' ); ?>" style="width:75px;">
				<input type="button" value="wp-config" id="btn_service4" class="swm-service-btn" name="btns_service" title="<?php echo esc_attr( 'wp-config.php of site' ); ?>" style="width:75px;">
				<input type="button" value="wp-cron" id="btn_service5" class="swm-service-btn" name="btns_service" title="<?php echo esc_attr( 'wp-cron events of site' ); ?>" style="width:75px;">
				<input type="button" value="statistic" id="btn_service6" class="swm-service-btn" name="btns_service" title="<?php echo esc_attr( 'statistic of visits to site' ); ?>" style="width:75px;">
				<input type="button" value="console" id="btn_service8" class="swm-service-btn" name="btns_service" title="<?php echo esc_attr( 'console' ); ?>" style="width:75px;">

				<!-- Теперь тут будет чисто: class="swm-service-btn" или class="swm-service-btn blinking" -->
				<input type="button" value="debug.log" id="btn_service9" class="swm-service-btn <?php echo esc_attr( $class_button ); ?>" name="btns_service" title="<?php echo esc_attr( 'error log' ); ?>" style="width:75px;">
			</div>
			<?php
		}
	}

	/**
	 * Overrides the native WordPress display mode layout selector with custom AJAX triggers.
	 *
	 * Loops through authorized display templates (compact list summaries vs extended item excerpts),
	 * structures structural markup anchors, and injects interactive state parameters to preserve
	 * the active multi-tier filter context across layout transitions without a page reload.
	 *
	 * @since 1.0.0
	 * @protected
	 *
	 * @param string $current_mode The structural viewport configuration token ('list' or 'excerpt').
	 * @return void
	 */
	protected function view_switcher( $current_mode ) {
		$modes = array(
			'list'    => 'List View',
			'excerpt' => 'Excerpt View',
		);

		?>
		<div class="view-switch">
			<?php
			foreach ( $modes as $mode => $title ) {
				$class = ( $current_mode === $mode ) ? 'current' : '';

				// Превращаем ссылки в чистые AJAX-кнопки.
				printf(
					'<a href="#" class="view-%1$s %2$s swm-view-toggle" data-mode="%1$s" title="%3$s"><span class="screen-reader-text">%3$s</span></a>',
					esc_attr( $mode ),
					esc_attr( $class ),
					esc_html( $title )
				);
			}
			?>
		</div>
		<?php
	}

	/**
	 * Overrides the primary layout rendering loop to enforce footer control visibility.
	 *
	 * Evaluates the active dataset presence; if items exist, delegates orchestration to the
	 * parent native implementation; if the ledger is structurally empty, manually reconstructs the
	 * table container schema to force execute bottom service navigation bars despite zero record counts.
	 *
	 * @since 1.0.0
	 * @see \WP_List_Table::display()
	 * @return void
	 */
	public function display() {
		// If the elements exist in the database, we hand over control to the standard WordPress method.
		if ( $this->has_items() ) {
			parent::display();
			return;
		}

		// IF THE TABLE IS EMPTY: recreate the WP structure manually, but force the footer to render.
		$singular = $this->_args['singular'];
		$this->views();
		?>
		<div class="tablenav top">
			<?php $this->extra_tablenav( 'top' ); ?>
			<br class="clear" />
		</div>

		<table class="wp-list-table <?php echo esc_attr( implode( ' ', $this->get_table_classes() ) ); ?>">
			<thead>
				<tr><?php $this->print_column_headers(); ?></tr>
			</thead>
			<tbody id="the-list" data-wp-lists="list:<?php echo esc_attr( $singular ); ?>">
				<tr class="no-items">
					<td class="colspanchange" colspan="<?php echo esc_attr( $this->get_column_count() ); ?>">
						<?php $this->no_items(); ?>
					</td>
				</tr>
			</tbody>
			<tfoot>
				<tr><?php $this->print_column_headers( false ); ?></tr>
			</footer>
		</table>

		<div class="tablenav bottom">
			<!-- WordPress wouldn't normally reach this point, but we are calling this hook manually.-->
			<?php $this->extra_tablenav( 'bottom' ); ?>
			<br class="clear" />
		</div>
		<?php
	}

	/**
	 * Declares the collection of authorized administrative batch operations for selected items.
	 *
	 * Compiles and returns a dictionary mapping internal action execution commands (log clearing,
	 * raw deletion, printable report compiling) to sanitized layout strings for drop-down menus.
	 *
	 * @since 1.0.0
	 * @return array<string, string> Dictionary pairing bulk operation command tokens with UI selection text.
	 */
	public function get_bulk_actions() {
		$actions = array(
			'clear'  => esc_html( 'Clear' ),
			'delete' => esc_html( 'Delete' ),
			'report' => esc_html( 'Report' ),
		);
		return $actions;
	}

	/**
	 * Intercepts bulk system transactions, executes database batch tasks, and routes modal popup requests.
	 *
	 * Implements layered capability controls and token verifications, hooks standalone window components
	 * (visit profiles, blacklist editors) to dispatch JSON payloads, and process actions: drops rows lacking blocks,
	 * provisions transient keys for report assembly, or flushes database ban metrics while writing configuration
	 * exclusions directly to server security access tables.
	 *
	 * @since 1.0.0
	 * @see current_user_can
	 * @see wp_verify_nonce
	 * @see wp_send_json_success
	 * @see \sitewatchman\swm7\swm7_ip_del_from_file
	 *
	 * @return array{action: string, sent_count: int, affected_rows: int}|void Operation summary dictionary tracking mutations, or void if redirected.
	 */
	public function process_bulk_action() {
		global $wpdb;

		$affected_rows = 0;

		// 1. Считываем сервисную команду И кастомный AJAX-параметр swm7_bulk_action
		$btn_service = isset( $_REQUEST['btns_service'] ) ? sanitize_key( wp_unslash( $_REQUEST['btns_service'] ) ) : '';
		$action      = isset( $_REQUEST['swm7_bulk_action'] ) ? sanitize_key( wp_unslash( $_REQUEST['swm7_bulk_action'] ) ) : '-1';

		// =========================================================================
		// INTERCEPTION POINT FOR EDIT (BLACKLIST) & VISIT DETAILS POPUPS
		// =========================================================================

		if ( 'blacklist' === $btn_service || 'blacklist' === $action || 'visit_details' === $btn_service || 'visit_details' === $action ) {
			if ( ! current_user_can( 'manage_options' ) ) {
				wp_send_json_error( array( 'message' => 'Security check2 failed.' ) );
			}

			$id = isset( $_REQUEST['id'] ) ? intval( $_REQUEST['id'] ) : 0;

			ob_start();

			if ( 'visit_details' === $btn_service || 'visit_details' === $action ) {
				swm7_visit_details( $id );
			} else {
				swm7_black_list( $id );
			}

			$popup_html = ob_get_clean();

			wp_send_json_success(
				array(
					'html'  => '',
					'popup' => $popup_html,
				)
			);
		}

		// If no bulk action (delete, clear, report) is selected, exit.
		if ( ! $action || '-1' === $action || 'swm7_filter_table_ajax' === $action ) {
			return;
		}

		// 2. Standard security check (nonce) for bulk operations (deletion, clearing, etc.)
		$nonce = isset( $_REQUEST['swm7_nonce'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['swm7_nonce'] ) ) : '';

		if ( ! $nonce || ! wp_verify_nonce( $nonce, 'swm7_nonce' ) ) {
			wp_send_json_error( array( 'message' => 'Security check1 failed.' ) );
		}

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => 'Security check2 failed.' ) );
		}

		// 3. We parse the string containing comma-separated visit element IDs.
		$bulk_ids_raw = isset( $_REQUEST['bulk_ids'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['bulk_ids'] ) ) : '';
		$ids          = wp_parse_id_list( $bulk_ids_raw );

		if ( empty( $ids ) ) {
			wp_send_json_error( array( 'message' => 'Не выбраны элементы таблицы.' ) );
		}

		$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );

		switch ( $action ) {
			case 'delete':
				$query = sprintf(
					'DELETE FROM %s WHERE `id` IN (%s) AND LENGTH(`black_list`) = 0',
					$wpdb->prefix . 'swm7_visitors',
					$placeholders
				);

				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared
				$affected_rows = $wpdb->query(
					// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
					$wpdb->prepare( $query, $ids )
				);
				break;
			case 'report':
				$query = sprintf(
					'SELECT `id`, `uid`, `user_login`, `user_role`, `time_visit`, `user_ip`, `page_visit`, `page_from`, `info`, `black_list` FROM %s WHERE `id` IN (%s)',
					$wpdb->prefix . 'swm7_visitors',
					$placeholders
				);

				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared
				$result = $wpdb->get_results(
					$wpdb->prepare(
						// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
						$query,
						$ids
					),
					ARRAY_A
				);

				if ( ! empty( $result ) ) {
					$report_token = md5( wp_json_encode( $ids ) . wp_rand() );
					set_transient( 'swm7_report_' . $report_token, $result, 5 * MINUTE_IN_SECONDS );

					if ( ! empty( $result ) ) {
						$report_token = md5( wp_json_encode( $ids ) . wp_rand() );
						set_transient( 'swm7_report_' . $report_token, $result, 5 * MINUTE_IN_SECONDS );

						$report_url = add_query_arg(
							array(
								'action'    => 'swm7_generate_report',
								'report_id' => $report_token,
								'_wpnonce'  => wp_create_nonce( 'swm7_report_action' ),
							),
							admin_url( 'admin-post.php' )
						);
						wp_send_json_success(
							array(
								'redirect_url' => $report_url,
								'html'         => '',
								'popup'        => '',
							)
						);
					}
				}
				wp_send_json_error( array( 'message' => 'Нет данных для генерации отчета.' ) );
				break;
			case 'clear':
				// 1. Preparing and executing a SELECT query
				$query_select = sprintf(
					'SELECT `user_ip` FROM %s WHERE `id` IN (%s)',
					$wpdb->prefix . 'swm7_visitors',
					$placeholders
				);

				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$visitors = $wpdb->get_results(
					$wpdb->prepare(
						// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Запрос собран динамически для оператора IN.
						$query_select,
						$ids
					),
					ARRAY_A
				);

				// 2. Preparing and executing an UPDATE query
				$query = sprintf(
					'UPDATE %s SET `black_list` = NULL WHERE `id` IN (%s)',
					$wpdb->prefix . 'swm7_visitors',
					$placeholders
				);

				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$count_clear = $wpdb->query(
					$wpdb->prepare(
						// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Запрос собран динамически для оператора IN.
						$query,
						$ids
					)
				);
				$affected_rows = ( false === $count_clear ) ? 0 : $count_clear;

				if ( $count_clear && ! empty( $visitors ) ) {
					foreach ( $visitors as $visitor ) {
						$raw_ip = ! empty( $visitor['user_ip'] ) ? $visitor['user_ip'] : '';
						if ( ! empty( $raw_ip ) ) {
							$parts   = preg_split( '/[\r\n<]+/', $raw_ip );
							$user_ip = is_array( $parts ) && isset( $parts[0] ) ? trim( wp_strip_all_tags( $parts[0] ) ) : '';
							if ( filter_var( $user_ip, FILTER_VALIDATE_IP ) ) {
								swm7_ip_del_from_file( $user_ip );
							}
						}
					}
				}
				break;
		}

		return array(
			'action'        => $action,
			'sent_count'    => count( $ids ),
			'affected_rows' => $affected_rows,
		);
	}

	/**
	 * Compiles log entries on the fly to output a horizontal A4 layout optimized for print or PDF export.
	 *
	 * Enforces boundary capability locks and nonce verifications, extracts filtered transient records,
	 * clears the expired security keys, formats structural data columns embedding geolocation details
	 * and explicit ban reasons, injects layout CSS style matrices, and flushes the buffer to deliver
	 * the completed HTML workspace directly to the active client session.
	 *
	 * @since 1.0.0
	 * @see current_user_can
	 * @see wp_verify_nonce
	 * @see get_transient
	 * @return void
	 */
	public function swm7_create_report() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( 'Security check failed.' );
		}
		if ( ! isset( $_GET['_wpnonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_GET['_wpnonce'] ) ), 'swm7_report_action' ) ) {
			wp_die( 'Security check failed.' );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$report_token = isset( $_GET['report_id'] ) ? sanitize_key( $_GET['report_id'] ) : '';
		$result       = get_transient( 'swm7_report_' . $report_token );

		if ( ! $result || ! is_array( $result ) ) {
			wp_die( 'The report has expired or the data was not found. Please regenerate the report.' );
		}

		delete_transient( 'swm7_report_' . $report_token );

		$allowed_columns = array( 'id', 'uid', 'user_login', 'user_role', 'time_visit', 'user_ip', 'page_visit', 'page_from', 'info' );
		$tbody           = '';
		$num             = 1;

		foreach ( $result as $tr_value ) {
			$row_data = (array) $tr_value;
			$td       = '';
			$i        = 0;

			foreach ( $allowed_columns as $key ) {
				$td_value = isset( $row_data[ $key ] ) ? $row_data[ $key ] : '';

				if ( 'time_visit' === $key ) {
					$geo_meta = '';

					// 1. GeoIP provider coordinates.
					if ( ! empty( $row_data['provider_lat'] ) && ! empty( $row_data['provider_lon'] ) ) {
						$geo_meta .= sprintf(
							'<br><span style="color:#666; font-size:10px;">IP Geo: %f, %f</span>',
							floatval( $row_data['provider_lat'] ),
							floatval( $row_data['provider_lon'] )
						);
					}

					// 2. Precise GPS coordinates.
					if ( ! empty( $row_data['user_lat'] ) && ! empty( $row_data['user_lon'] ) ) {
						$geo_meta .= sprintf(
							'<br><span style="color:#2271b1; font-weight:bold; font-size:10px;">📍 GPS: %f, %f</span>',
							floatval( $row_data['user_lat'] ),
							floatval( $row_data['user_lon'] )
						);
					}

					$td_value .= $geo_meta;
				}

				if ( 'info' === $key ) {
					$info_output = $td_value;
					if ( ! empty( $row_data['black_list'] ) ) {
						$black_list = json_decode( $row_data['black_list'], true );
						if ( is_array( $black_list ) ) {
							$ban_details = '<br><span style="color:red; font-weight:bold;">[BANNED]</span><br>';
							if ( ! empty( $black_list['ban_message'] ) ) {
								$ban_details .= 'Reason: ' . esc_html( $black_list['ban_message'] ) . '<br>';
							}
							$info_output .= $ban_details;
						}
					}
					$td_value = $info_output;
				}

				$escaped_td_value = wp_kses(
					$td_value,
					array(
						'span' => array( 'style' => true ),
						'br'   => array(),
						'b'    => array(),
					)
				);

				$td .= sprintf( '<td class="td%d">%s</td>', intval( $i ), $escaped_td_value );
				++$i;
			}
			$tbody .= '<tr>' . $td . '</tr>';
			++$num;
		}

		$table = "<table>
			<thead>
				<tr>
					<th class='td0'>№</th><th class='td1'>UID</th><th class='td2'>Login</th><th class='td3'>Role</th>
					<th class='td4'>Date visit</th><th class='td5'>Visitor IP</th><th class='td6'>Page visit</th>
					<th class='td7'>Page from</th><th class='td8'>Info</th>
				</tr>
			</thead>
			<tbody>{$tbody}</tbody>
		</table>";

		$copyright = 'Belarus, Minsk © ' . current_time( 'Y' ) . '. Developer: Oleg Klenitsky';

		if ( ob_get_length() ) {
			ob_clean();
		}

		?>
		<!doctype html>
		<html lang="en">
		<head>
			<meta charset="utf-8" />
			<meta name="viewport" content="width=device-width, initial-scale=1" />
			<title>Report of SiteWatchman</title>
			<?php
			wp_register_style( 'swm-report-css', false, array(), '1.0.0' );
			wp_enqueue_style( 'swm-report-css' );

			$custom_css = '
				@page { size: A4 landscape; margin: 10mm 15mm; }
				body { font-family: -apple-system, sans-serif; color: #333; margin: 20px; font-size: 13px; }
				h1 { font-size: 20px; border-bottom: 2px solid #2271b1; padding-bottom: 10px; margin-bottom: 20px; }
				.report-actions { margin-bottom: 20px; }
				.btn-print { background: #2271b1; color: #fff; border: none; padding: 8px 16px; font-weight: 600; border-radius: 4px; cursor: pointer; font-size: 14px; }
				.btn-print:hover { background: #135e96; }
				table { table-layout: fixed; width: 100%; border-collapse: collapse; }
				th { background-color: #f0f0f1; border: 1px solid #dcdcde; padding: 8px; font-weight: 600; text-align: left; }
				td { border: 1px solid #dcdcde; padding: 8px; word-wrap: break-word; vertical-align: top; }
				.td0 { width: 4%; } .td1 { width: 5%; } .td2, .td3 { width: 10%; } .td4 { width: 13%; } .td5 { width: 14%; } .td6, .td7 { width: 17%; } .td8 { width: 10%; }
				tr:nth-child(even) { background-color: #f9f9f9; }
				footer { margin-top: 30px; border-top: 1px solid #dcdcde; padding-top: 10px; font-size: 11px; color: #646970; }
				@media print { .report-actions { display: none; } tr { page-break-inside: avoid; } thead { display: table-header-group; } }
			';
			wp_add_inline_style( 'swm-report-css', $custom_css );
			wp_print_styles( array( 'swm-report-css' ) );
			?>
		</head>
		<body>
			<div class="report-actions">
				<button class="btn-print" onclick="window.print();">🖨️ Print / Save as PDF</button>
			</div>
			<h1>Report of SiteWatchman: visitors of site (<?php echo esc_html( current_time( 'mysql' ) ); ?>)</h1>
			<?php
			echo wp_kses(
				$table,
				array(
					'table' => array(),
					'thead' => array(),
					'tbody' => array(),
					'tr'    => array(),
					'th'    => array( 'class' => true ),
					'td'    => array( 'class' => true ),
					'span'  => array( 'style' => true ),
					'br'    => array(),
					'b'     => array(),
				)
			);
			?>
			<footer>
				<img src="<?php echo esc_url( plugins_url( 'images/flags/BY.gif', __FILE__ ) ); ?>" alt="BY">
				<?php echo esc_html( $copyright ); ?>
			</footer>
		</body>
		</html>
		<?php
		exit;
	}
}
