<?php
/**
 * Description: Create tables: swm7_visitors, swm7_countries.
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
 * Creates database tables and safely populates initial country assets.
 *
 * @return bool True upon successful execution of operations.
 */
function swm7_create_tables() {
	global $wpdb;

	require_once ABSPATH . 'wp-admin/includes/upgrade.php';
	$charset_collate = $wpdb->get_charset_collate();

	// Table 1: swm7_visitors.
	$sql_visitors = "CREATE TABLE {$wpdb->prefix}swm7_visitors (
		id int(11) NOT NULL AUTO_INCREMENT,
		uid int(11) NOT NULL,
		user_login varchar(60) NOT NULL,
		user_role varchar(30) NOT NULL,
		status varchar(60) NOT NULL,
		time_visit datetime NOT NULL,
		user_ip varchar(100) NOT NULL,
		user_ip_info longtext NOT NULL,
		black_list longtext NOT NULL,
		page_visit longtext NOT NULL,
		page_from longtext NOT NULL,
		info longtext NOT NULL,
		provider_lat decimal(10,8) DEFAULT NULL,
		provider_lon decimal(11,8) DEFAULT NULL,
		user_lat decimal(10,8) DEFAULT NULL,
		user_lon decimal(11,8) DEFAULT NULL,
		PRIMARY KEY  (id),
		KEY uid  (uid),
		KEY user_ip  (user_ip),
		KEY time_visit  (time_visit)
	) $charset_collate;";

	dbDelta( $sql_visitors );

	// Table 2: swm7_countries.
	$sql_countries = "CREATE TABLE {$wpdb->prefix}swm7_countries (
		cid int(4) unsigned NOT NULL AUTO_INCREMENT,
		code char(2) NOT NULL,
		name varchar(150) NOT NULL,
		latitude float NOT NULL,
		longitude float NOT NULL,
		PRIMARY KEY  (cid)
	) $charset_collate;";

	dbDelta( $sql_countries );

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	$wpdb->query( "TRUNCATE TABLE {$wpdb->prefix}swm7_countries" );

	$countries_file = __DIR__ . '/swm-countries.php';

	if ( file_exists( $countries_file ) ) {
		require_once $countries_file;
	}

	if ( function_exists( __NAMESPACE__ . '\swm7_sql_countries' ) ) {
		$countries_data = swm7_sql_countries();

		if ( is_array( $countries_data ) && ! empty( $countries_data ) ) {
			foreach ( $countries_data as $row ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
				$wpdb->insert(
					$wpdb->prefix . 'swm7_countries',
					array(
						'cid'       => (int) $row[0],
						'code'      => sanitize_text_field( $row[1] ),
						'name'      => sanitize_text_field( $row[2] ),
						'latitude'  => (float) $row[3],
						'longitude' => (float) $row[4],
					),
					array( '%d', '%s', '%s', '%f', '%f' )
				);
			}
		}
	}

	return true;
}
