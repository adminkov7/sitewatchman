<?php
/**
 * Description: Deletes the tables of the plugin and plugin settings from the database of the website.
 *
 * @package     SiteWatchmanPro
 * @author      Oleg Klenitsky <klenitskiy.oleg@mail.ru>
 * @copyright   2026 Oleg Klenitsky
 * @license     GPL-2.0-or-later
 * @version     1.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit();
}
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit();
}

global $wpdb;

delete_option( 'swm7_main_settings' );

// Delete table wp_swm7_visitors.
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}swm7_visitors" ); // phpcs:ignore WordPress.DB

// Delete table wp_swm7_countries.
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}swm7_countries" ); // phpcs:ignore WordPress.DB

// Delete table wp_swm7_visitors_cross_table.
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}swm7_visitors_cross_table" ); // phpcs:ignore WordPress.DB
