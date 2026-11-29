<?php
/**
 * Description: Create statistics table of visits.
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
 * Deconstructs and parses raw client User-Agent strings to extract core operational environmental signatures.
 *
 * Instantiates the system browser evaluation driver to inspect the client connection metadata, isolates search engine indexers
 * and scraping scripts via strict automated crawler detection rules, identifies host architectural platforms, and maps the
 * layout configuration down to clear mobile or desktop physical device vectors.
 *
 * @since 1.0.0
 * @see \sitewatchman\swm7\Swm7_Browser::swm7_browser_data()
 * @see \sitewatchman\swm7\Swm7_Browser::swm7_get_browser()
 * @see \sitewatchman\swm7\Swm7_Browser::swm7_is_robot()
 * @see \sitewatchman\swm7\Swm7_Browser::swm7_get_platform()
 * @see \sitewatchman\swm7\Swm7_Browser::swm7_is_mobile()
 *
 * @param string $user_agent The raw HTTP User-Agent string payload transmitted by the client browser.
 * @return array<string, string> Structured client environment matrix mapping browser names, platform types, and device forms.
 */
function swm7_parse_user_agent( $user_agent ) {
	$browser  = 'unknown';
	$platform = 'unknown';
	$device   = 'unknown';

	if ( ! $user_agent ) {
		return $empty;
	}

	$browser_info = new Swm7_Browser();
	$browser_info->swm7_browser_data( $user_agent );

	$browser = $browser_info->swm7_get_browser();

	if ( $browser_info->swm7_is_robot() ) {
		return array( 'browser' => $browser );
	} else {
		$platform = $browser_info->swm7_get_platform();
		if ( $browser_info->swm7_is_mobile() ) {
			$device = 'mobile';
		} else {
			$device = 'desktop';
		}
		return array(
			'browser'  => $browser,
			'platform' => $platform,
			'device'   => $device,
		);
	}
}

/**
 * Compiles and aggregates filtered client environment datasets to feed graphical analytics matrices.
 *
 * Enforces cryptographic anti-CSRF token validation routines, evaluates transient memory caches to eliminate duplicate
 * database query overhead, extracts active multi-level filtering variables from the global request scope, and constructs
 * optimized SQL preparation blocks. Dynamically switches database targets based on temporal parameters and tracking states,
 * extracts raw browser log buffers, dispatches them for user-agent parsing, and maps aggregated value frequencies
 * cross-referenced by specific reporting categories.
 *
 * @since 1.0.0
 * @see wp_verify_nonce
 * @see sanitize_key
 * @see sanitize_text_field
 * @see wp_cache_get
 * @see wp_cache_set
 * @see \wpdb::esc_like()
 * @see \wpdb::prepare()
 * @see \wpdb::get_results()
 * @see swm7_parse_user_agent
 *
 * @param array|null $where_level1 Optional. Legacy structural query filter parameters map.
 * @param string     $where        The active security state evaluation category (e.g., 'visits', 'success', 'failed', 'robot', 'black_list').
 * @return array<string, array<string, int>> A tabulated frequency map of environment slices, or an empty matrix on failure or empty records.
 */
function swm7_create_graph_stat( $where_level1, $where ) {
	global $wpdb;

	if ( ! isset( $_POST['swm7_nonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['swm7_nonce'] ) ), 'swm7_nonce' ) ) {
		return array();
	}

	$graph_type = isset( $_POST['graph_type'] ) ? sanitize_text_field( wp_unslash( $_POST['graph_type'] ) ) : '';

	$current_year = gmdate( 'Y' );

	$cache_key   = 'swm7_analytics_';
	$cache_group = 'swm7_stats';
	$records     = wp_cache_get( $cache_key, $cache_group );

	if ( false === $records ) {
		// 1. Read filtering parameters from $_REQUEST.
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

		// 2. Assign variables for level 1 placeholders.
		$arg_role    = ! empty( $_req_role ) ? $_req_role : '%';
		$arg_country = ! empty( $_req_country ) ? '%<br>' . $wpdb->esc_like( $_req_country ) . '<br>%' : '%';

		$search_wildcard = ! empty( $_req_search ) ? '%' . $wpdb->esc_like( $_req_search ) . '%' : '%';
		$arg_search1     = $search_wildcard;
		$arg_search2     = $search_wildcard;

		// We separate the logic based on whether the date is being filtered.
		$is_time_filtered = ( ! empty( $_req_time ) && strlen( $_req_time ) >= 6 );

		if ( $is_time_filtered ) {
			$arg_year  = absint( substr( $_req_time, 0, 4 ) );
			$arg_month = absint( substr( $_req_time, -2 ) );

			// 3. We execute requests for the date filter (passing all 7 parameters as a list).
			if ( 'visits' === $where ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$records = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT info FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND YEAR(time_visit) = %d AND MONTH(time_visit) = %d AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s) AND status LIKE %s",
						$arg_role,
						$arg_year,
						$arg_month,
						$arg_country,
						$arg_search1,
						$arg_search2,
						'%'
					),
					ARRAY_A
				);
			} elseif ( 'black_list' === $where ) {
				// There are 6 placeholders in the blacklist, as the status is not checked at the end.
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$records = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT info FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND YEAR(time_visit) = %d AND MONTH(time_visit) = %d AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s) AND black_list IS NOT NULL AND black_list <> ''",
						$arg_role,
						$arg_year,
						$arg_month,
						$arg_country,
						$arg_search1,
						$arg_search2
					),
					ARRAY_A
				);
			} else {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$records = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT info FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND YEAR(time_visit) = %d AND MONTH(time_visit) = %d AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s) AND status LIKE %s",
						$arg_role,
						$arg_year,
						$arg_month,
						$arg_country,
						$arg_search1,
						$arg_search2,
						$where
					),
					ARRAY_A
				);
			}
		} else {
			// 4. Executing queries for the filter without a date (using `LIKE %s` instead of `YEAR`/`MONTH`).
			$arg_time_wildcard = '%';

			if ( 'visits' === $where ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$records = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT info FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND time_visit LIKE %s AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s) AND status LIKE %s",
						$arg_role,
						$arg_time_wildcard,
						$arg_country,
						$arg_search1,
						$arg_search2,
						'%'
					),
					ARRAY_A
				);
			} elseif ( 'black_list' === $where ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$records = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT info FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND time_visit LIKE %s AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s) AND black_list IS NOT NULL AND black_list <> ''",
						$arg_role,
						$arg_time_wildcard,
						$arg_country,
						$arg_search1,
						$arg_search2
					),
					ARRAY_A
				);
			} else {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$records = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT info FROM {$wpdb->prefix}swm7_visitors WHERE user_role LIKE %s AND time_visit LIKE %s AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s) AND status LIKE %s",
						$arg_role,
						$arg_time_wildcard,
						$arg_country,
						$arg_search1,
						$arg_search2,
						$where
					),
					ARRAY_A
				);
			}
		}

		wp_cache_set( $cache_key, $records, 'swm7_visitors_group' );
	}

	if ( empty( $records ) ) {
		return array();
	}

	$data_graph = array();
	foreach ( $records as $part ) {
		$part = array_shift( $part );
		$part = stripcslashes( $part );

		if ( ! strpos( $part, 'null' ) ) {
			$result = swm7_parse_user_agent( $part );

			switch ( $graph_type ) {
				case 'browser':
					if ( isset( $result['browser'] ) ) {
						$data_graph['browser'][] = $result['browser'];
					}
					break;
				case 'device':
					if ( isset( $result['device'] ) ) {
						$data_graph['device'][] = $result['device'];
					}
					break;
				case 'platform':
					if ( isset( $result['platform'] ) ) {
						$data_graph['platform'][] = $result['platform'];
					}
					break;
			}
		}
	}

	if ( ! empty( $data_graph ) ) {
		switch ( $graph_type ) {
			case 'browser':
				$data_graph['browser'] = array_count_values( ( $data_graph['browser'] ) );
				break;
			case 'device':
				$data_graph['device'] = array_count_values( ( $data_graph['device'] ) );
				break;
			case 'platform':
				$data_graph['platform'] = array_count_values( ( $data_graph['platform'] ) );
				break;
		}
	}

	return $data_graph;
}

/**
 * Compiles a two-dimensional geographic traffic matrix aggregated across 12 calendar months for tabular rendering.
 *
 * Enforces cryptographic anti-CSRF nonce validation arrays, interrogates the persistent cache layer to optimize query overhead,
 * extracts active multi-level sorting vectors from global requests, and constructs complex relational SQL selection queries.
 * Performs cross-tabulation via conditional summation arrays (`SUM(IF())`) to aggregate chronological connection metrics,
 * maps data rows cleanly into individual international country codes, and caches the multi-dimensional dataset results.
 *
 * @since 1.0.0
 * @see wp_verify_nonce
 * @see sanitize_key
 * @see sanitize_text_field
 * @see wp_cache_get
 * @see wp_cache_set
 * @see \wpdb::esc_like()
 * @see \wpdb::prepare()
 * @see \wpdb::get_results()
 *
 * @param array|string|null $where_level1 Optional. Structural query parameters map.
 * @param string            $where        The active security state evaluation category (e.g., 'visits', 'success', 'failed', 'robot', 'black_list').
 * @return array<int, array<string, string|int>> A collection of structural database rows grouped by country codes and month tallies.
 */
function swm7_create_table_stat( $where_level1, $where ) {
	global $wpdb;

	if ( ! isset( $_POST['swm7_nonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['swm7_nonce'] ) ), 'swm7_nonce' ) ) {
		return array();
	}

	$current_year = gmdate( 'Y' );

	$cache_key   = 'swm7_analytics_';
	$cache_group = 'swm7_stats';
	$records     = wp_cache_get( $cache_key, $cache_group );

	if ( false === $records ) {
		// 1. Считываем параметры фильтрации из универсального массива $_REQUEST.
		$req_role    = isset( $_REQUEST['filter_level1_role'] ) ? sanitize_key( wp_unslash( $_REQUEST['filter_level1_role'] ) ) : '';
		$req_time    = isset( $_REQUEST['filter_level1_time'] ) ? sanitize_key( wp_unslash( $_REQUEST['filter_level1_time'] ) ) : '';
		$req_country = isset( $_REQUEST['filter_level1_country'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['filter_level1_country'] ) ) : '';
		$req_search  = isset( $_REQUEST['filter_level1_search'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['filter_level1_search'] ) ) : '';

		if ( 'all roles' === strtolower( $req_role ) ) {
			$req_role = '';
		}
		if ( 'all months' === strtolower( $req_time ) ) {
			$req_time = '';
		}
		if ( 'all countries' === strtolower( $req_country ) ) {
			$req_country = '';
		}

		// 2. We assign variables for the first-level placeholders.
		$arg_role    = ! empty( $req_role ) ? $req_role : '%';
		$arg_country = ! empty( $req_country ) ? '%<br>' . $wpdb->esc_like( $req_country ) . '<br>%' : '%';

		$search_wildcard = ! empty( $req_search ) ? '%' . $wpdb->esc_like( $req_search ) . '%' : '%';
		$arg_search1     = $search_wildcard;
		$arg_search2     = $search_wildcard;

		// We check whether the date/month filter is active.
		$is_time_filtered = ( ! empty( $req_time ) && strlen( $req_time ) >= 6 );

		$arg_ip_wildcard = '%<br>%';

		if ( $is_time_filtered ) {
			$arg_year  = absint( substr( $req_time, 0, 4 ) );
			$arg_month = absint( substr( $req_time, -2 ) );

			if ( 'visits' === $where ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$records = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT
							SUBSTRING_INDEX(SUBSTRING_INDEX(user_ip, '<br>', 2), '<br>', -1) AS tbl_country,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '01', 1, 0)) AS `jan`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '02', 1, 0)) AS `feb`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '03', 1, 0)) AS `mar`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '04', 1, 0)) AS `apr`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '05', 1, 0)) AS `may`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '06', 1, 0)) AS `jun`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '07', 1, 0)) AS `jul`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '08', 1, 0)) AS `aug`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '09', 1, 0)) AS `sep`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '10', 1, 0)) AS `oct`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '11', 1, 0)) AS `nov`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '12', 1, 0)) AS `dec`
						FROM {$wpdb->prefix}swm7_visitors
						WHERE user_ip IS NOT NULL AND user_ip != '' AND user_ip LIKE %s
						  AND user_role LIKE %s AND YEAR(time_visit) = %d AND MONTH(time_visit) = %d AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s)
						  AND DATE_FORMAT(time_visit, '%%Y') = %s GROUP BY tbl_country ORDER BY tbl_country ASC",
						$arg_ip_wildcard,
						$arg_role,
						$arg_year,
						$arg_month,
						$arg_country,
						$arg_search1,
						$arg_search2,
						$current_year
					),
					ARRAY_A
				);
			} elseif ( 'black_list' === $where ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$records = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT
							SUBSTRING_INDEX(SUBSTRING_INDEX(user_ip, '<br>', 2), '<br>', -1) AS tbl_country,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '01', 1, 0)) AS `jan`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '02', 1, 0)) AS `feb`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '03', 1, 0)) AS `mar`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '04', 1, 0)) AS `apr`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '05', 1, 0)) AS `may`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '06', 1, 0)) AS `jun`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '07', 1, 0)) AS `jul`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '08', 1, 0)) AS `aug`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '09', 1, 0)) AS `sep`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '10', 1, 0)) AS `oct`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '11', 1, 0)) AS `nov`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '12', 1, 0)) AS `dec`
						FROM {$wpdb->prefix}swm7_visitors
						WHERE user_ip IS NOT NULL AND user_ip != '' AND user_ip LIKE %s
						  AND user_role LIKE %s AND YEAR(time_visit) = %d AND MONTH(time_visit) = %d AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s)
						  AND black_list IS NOT NULL AND black_list <> '' AND DATE_FORMAT(time_visit, '%%Y') = %s GROUP BY tbl_country ORDER BY tbl_country ASC",
						$arg_ip_wildcard,
						$arg_role,
						$arg_year,
						$arg_month,
						$arg_country,
						$arg_search1,
						$arg_search2,
						$current_year
					),
					ARRAY_A
				);
			} else {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$records = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT
							SUBSTRING_INDEX(SUBSTRING_INDEX(user_ip, '<br>', 2), '<br>', -1) AS tbl_country,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '01', 1, 0)) AS `jan`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '02', 1, 0)) AS `feb`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '03', 1, 0)) AS `mar`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '04', 1, 0)) AS `apr`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '05', 1, 0)) AS `may`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '06', 1, 0)) AS `jun`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '07', 1, 0)) AS `jul`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '08', 1, 0)) AS `aug`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '09', 1, 0)) AS `sep`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '10', 1, 0)) AS `oct`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '11', 1, 0)) AS `nov`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '12', 1, 0)) AS `dec`
						FROM {$wpdb->prefix}swm7_visitors
						WHERE user_ip IS NOT NULL AND user_ip != '' AND user_ip LIKE %s
						  AND user_role LIKE %s AND YEAR(time_visit) = %d AND MONTH(time_visit) = %d AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s)
						  AND status LIKE %s AND DATE_FORMAT(time_visit, '%%Y') = %s GROUP BY tbl_country ORDER BY tbl_country ASC",
						$arg_ip_wildcard,
						$arg_role,
						$arg_year,
						$arg_month,
						$arg_country,
						$arg_search1,
						$arg_search2,
						$where,
						$current_year
					),
					ARRAY_A
				);
			}
		} else {
			$arg_time_wildcard = '%';

			if ( 'visits' === $where ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$records = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT
							SUBSTRING_INDEX(SUBSTRING_INDEX(user_ip, '<br>', 2), '<br>', -1) AS tbl_country,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '01', 1, 0)) AS `jan`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '02', 1, 0)) AS `feb`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '03', 1, 0)) AS `mar`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '04', 1, 0)) AS `apr`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '05', 1, 0)) AS `may`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '06', 1, 0)) AS `jun`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '07', 1, 0)) AS `jul`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '08', 1, 0)) AS `aug`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '09', 1, 0)) AS `sep`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '10', 1, 0)) AS `oct`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '11', 1, 0)) AS `nov`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '12', 1, 0)) AS `dec`
						FROM {$wpdb->prefix}swm7_visitors
						WHERE user_ip IS NOT NULL AND user_ip != '' AND user_ip LIKE %s
						  AND user_role LIKE %s AND time_visit LIKE %s AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s)
						  AND DATE_FORMAT(time_visit, '%%Y') = %s GROUP BY tbl_country ORDER BY tbl_country ASC",
						$arg_ip_wildcard,
						$arg_role,
						$arg_time_wildcard,
						$arg_country,
						$arg_search1,
						$arg_search2,
						$current_year
					),
					ARRAY_A
				);
			} elseif ( 'black_list' === $where ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$records = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT
							SUBSTRING_INDEX(SUBSTRING_INDEX(user_ip, '<br>', 2), '<br>', -1) AS tbl_country,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '01', 1, 0)) AS `jan`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '02', 1, 0)) AS `feb`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '03', 1, 0)) AS `mar`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '04', 1, 0)) AS `apr`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '05', 1, 0)) AS `may`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '06', 1, 0)) AS `jun`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '07', 1, 0)) AS `jul`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '08', 1, 0)) AS `aug`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '09', 1, 0)) AS `sep`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '10', 1, 0)) AS `oct`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '11', 1, 0)) AS `nov`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '12', 1, 0)) AS `dec`
						FROM {$wpdb->prefix}swm7_visitors
						WHERE user_ip IS NOT NULL AND user_ip != '' AND user_ip LIKE %s
						  AND user_role LIKE %s AND time_visit LIKE %s AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s)
						  AND black_list IS NOT NULL AND black_list <> '' AND DATE_FORMAT(time_visit, '%%Y') = %s GROUP BY tbl_country ORDER BY tbl_country ASC",
						$arg_ip_wildcard,
						$arg_role,
						$arg_time_wildcard,
						$arg_country,
						$arg_search1,
						$arg_search2,
						$current_year
					),
					ARRAY_A
				);
			} else {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$records = $wpdb->get_results(
					$wpdb->prepare(
						"SELECT
							SUBSTRING_INDEX(SUBSTRING_INDEX(user_ip, '<br>', 2), '<br>', -1) AS tbl_country,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '01', 1, 0)) AS `jan`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '02', 1, 0)) AS `feb`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '03', 1, 0)) AS `mar`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '04', 1, 0)) AS `apr`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '05', 1, 0)) AS `may`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '06', 1, 0)) AS `jun`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '07', 1, 0)) AS `jul`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '08', 1, 0)) AS `aug`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '09', 1, 0)) AS `sep`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '10', 1, 0)) AS `oct`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '11', 1, 0)) AS `nov`,
							SUM(IF(DATE_FORMAT(time_visit, '%%m') = '12', 1, 0)) AS `dec`
						FROM {$wpdb->prefix}swm7_visitors
						WHERE user_ip IS NOT NULL AND user_ip != '' AND user_ip LIKE %s
						  AND user_role LIKE %s AND time_visit LIKE %s AND user_ip LIKE %s AND (user_login LIKE %s OR user_ip LIKE %s)
						  AND status LIKE %s AND DATE_FORMAT(time_visit, '%%Y') = %s GROUP BY tbl_country ORDER BY tbl_country ASC",
						$arg_ip_wildcard,
						$arg_role,
						$arg_time_wildcard,
						$arg_country,
						$arg_search1,
						$arg_search2,
						$where,
						$current_year
					),
					ARRAY_A
				);
			}
		}

		wp_cache_set( $cache_key, $records, $cache_group, MINUTE_IN_SECONDS );
	}

	return $records;
}

/**
 * Processes asynchronous background AJAX endpoints to serve structured analytics data for the statistics reporting panel.
 *
 * Mandates explicit high-privilege access verification and verifies anti-CSRF token matrices to authorize data exposure.
 * Synchronizes global traffic filters, instantiates the central list table driver to compile active visit tallies,
 * and handles conditional layout routing. In table mode, captures real-time monthly country grids via output buffer maps;
 * in graph mode, directly formats raw client platform metrics for immediate integration with frontend rendering systems.
 *
 * @since 1.0.0
 * @see wp_send_json_error
 * @see wp_verify_nonce
 * @see sanitize_key
 * @see sanitize_text_field
 * @see get_option
 * @see \sitewatchman\swm7\swm7_Visitors::prepare_items()
 * @see \sitewatchman\swm7\swm7_Visitors::swm7_get()
 * @see swm7_create_table_stat
 * @see swm7_create_graph_stat
 * @see wp_send_json_success
 *
 * @return void
 */
function swm7_get_popup_stat_ajax_handler() {
	global $wpdb;

	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( 'Forbidden', 403 );
	}

	if ( ! isset( $_POST['swm7_nonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['swm7_nonce'] ) ), 'swm7_nonce' ) ) {
		wp_send_json_error( 'Nonce verification failed', 403 );
	}

	$view_format = isset( $_POST['view_format'] ) ? sanitize_text_field( wp_unslash( $_POST['view_format'] ) ) : 'table';
	$radio_stat  = isset( $_POST['radio_stat'] ) ? sanitize_text_field( wp_unslash( $_POST['radio_stat'] ) ) : '';

	// Retrieve the first-level filter conditions (filter_role, filter_time, filter_country, swm7_search_query).
	$filter_level1 = get_option( 'swm7_filter_level1' );

	$_REQUEST['filter_level1_role']    = $filter_level1['filter_level1_role'];
	$_REQUEST['filter_level1_time']    = $filter_level1['filter_level1_time'];
	$_REQUEST['filter_level1_country'] = $filter_level1['filter_level1_country'];
	$_REQUEST['filter_level1_search']  = $filter_level1['filter_level1_search'];

	$where_level1 = swm7_Visitors::swm7_make_where_query();

	$visitors_table = new swm7_Visitors();
	$visitors_table->prepare_items();

	$counters = array(
		'all_total'        => swm7_Visitors::swm7_get( 'allTotal' ),
		'visits_total'     => swm7_Visitors::swm7_get( 'visitsTotal' ),
		'success_total'    => swm7_Visitors::swm7_get( 'successTotal' ),
		'failed_total'     => swm7_Visitors::swm7_get( 'failedTotal' ),
		'robots_total'     => swm7_Visitors::swm7_get( 'robotsTotal' ),
		'black_list_total' => swm7_Visitors::swm7_get( 'blacklistTotal' ),
	);

	// === SCENARIO 1: TABLE mode requested ===
	if ( 'table' === $view_format ) {
		// We obtain a new array of countries expanded across 12 months.
		$records_table_stat = swm7_create_table_stat( $where_level1, $radio_stat );

		if ( empty( $records_table_stat ) ) {
			wp_send_json_success(
				array(
					'type'     => 'table',
					'counters' => $counters,
					'html'     => '<p style="text-align:center; padding:20px;">No data found for this criteria.</p>',
				)
			);
		}

		// An array of month keys for correct mapping against SQL results.
		$months = array( 'jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec' );

		// We enable buffering to capture the table's HTML markup.
		ob_start();
		?>
		<table class="table_stat">
			<thead class="thead_stat">
				<tr>
					<th class="stat_th">Code</th>
					<th class="stat_th">jan</th>
					<th class="stat_th">feb</th>
					<th class="stat_th">mar</th>
					<th class="stat_th">apr</th>
					<th class="stat_th">may</th>
					<th class="stat_th">jun</th>
					<th class="stat_th">jul</th>
					<th class="stat_th">aug</th>
					<th class="stat_th">sep</th>
					<th class="stat_th">oct</th>
					<th class="stat_th">nov</th>
					<th class="stat_th">dec</th>
				</tr>
			</thead>
			<tbody class="tbody_stat">
				<?php foreach ( $records_table_stat as $record ) : ?>
					<tr>
						<!-- Display the two-digit country code.-->
						<td class="stat_td swm-stat-td-wide" style="font-weight: bold;">
							<?php echo esc_html( $record['tbl_country'] ); ?>
						</td>

						<!-- We display 12 month columns.-->
						<?php
						foreach ( $months as $month ) :
							$val   = isset( $record[ $month ] ) ? intval( $record[ $month ] ) : 0;
							$style = ( 0 === $val ) ? 'color: #bbb;' : 'font-weight: bold;';
							?>
							<td class="stat_td swm-stat-td-narrow" style="<?php echo esc_attr( $style ); ?>">
								<?php echo esc_html( $val ); ?>
							</td>
							<?php
						endforeach;
						?>
					</tr>
				<?php endforeach; ?>
			</tbody>
			<tfoot class="tfoot_stat">
				<tr>
					<th class="stat_th">Code</th>
					<th class="stat_th">jan</th>
					<th class="stat_th">feb</th>
					<th class="stat_th">mar</th>
					<th class="stat_th">apr</th>
					<th class="stat_th">may</th>
					<th class="stat_th">jun</th>
					<th class="stat_th">jul</th>
					<th class="stat_th">aug</th>
					<th class="stat_th">sep</th>
					<th class="stat_th">oct</th>
					<th class="stat_th">nov</th>
					<th class="stat_th">dec</th>
				</tr>
			</tfoot>
		</table>
		<?php
		$html_output = ob_get_clean();

		wp_send_json_success(
			array(
				'type'     => 'table',
				'counters' => $counters,
				'html'     => $html_output,
			)
		);
	}

	// === SCENARIO 2: GRAPH mode requested ===
	if ( 'graph' === $view_format ) {
		$records_graph_stat = swm7_create_graph_stat( $where_level1, $radio_stat );

		if ( empty( $records_graph_stat ) ) {
			wp_send_json_success(
				array(
					'type'      => 'graph',
					'counters'  => $counters,
					'graphData' => null,
				)
			);
		}

		// Returning data for rendering Google Charts.
		wp_send_json_success(
			array(
				'type'      => 'graph',
				'counters'  => $counters,
				'graphData' => $records_graph_stat,
			)
		);
	}

	wp_send_json_error( 'Unknown view format.' );
}
