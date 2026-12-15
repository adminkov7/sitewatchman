<?php
/**
 * Description: Gets information about the visitor's IP address.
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

if ( ! function_exists( 'WP_Filesystem' ) ) {
	require_once ABSPATH . 'wp-admin/includes/file.php';
}

if ( \WP_Filesystem() ) {
	global $wp_filesystem;
}

/**
 * Routes and orchestrates network identifier processing through designated external WHOIS/GeoIP telemetry providers.
 *
 * Validates incoming semantic network signatures, translates host domain names into physical network coordinates via DNS
 * loopbacks when necessary, evaluates transient local caches to bypass duplicate socket overhead, and dispatches requests
 * to specialized lookup drivers before committing successfully mapped structural telemetry datasets for 24 hours.
 *
 * @since 1.0.0
 * @see filter_var
 * @see gethostbyname
 * @see get_transient
 * @see set_transient
 * @see swm7_ip_api
 * @see swm7_ip_info
 * @see swm7_ipapi_geo
 * @see swm7_geobytes
 *
 * @param string $ip_or_dns A valid raw IPv4/IPv6 address or resolvable domain name target.
 * @param string $who_is    The distinct structural identifier token representing the chosen lookup service provider.
 * @return array<string, string|bool> Unified structural metadata mapping geographic coordinates, error flags, and target metrics.
 */
function swm7_who_is( $ip_or_dns, $who_is ) {
	if ( filter_var( $ip_or_dns, FILTER_VALIDATE_IP ) ) {
		$user_ip = $ip_or_dns;
	} else {
		$user_ip = gethostbyname( $ip_or_dns );
		if ( false === filter_var( $user_ip, FILTER_VALIDATE_IP ) ) {
			return array(
				'failed'    => 'IP not valid',
				'user_ip'   => '',
				'ip_or_dns' => $ip_or_dns,
				'who_is'    => $who_is,
			);
		}
	}

	if ( 'none' === $who_is ) {
		return array( 'failed' => 'WHO-IS service: None' );
	}

	$transient_key = 'swm_geo_' . md5( $user_ip . '_' . $who_is );
	$cached_data   = get_transient( $transient_key );

	if ( false !== $cached_data ) {
		return $cached_data;
	}

	switch ( $who_is ) {
		case 'IP-API':
			$result = swm7_ip_api( $user_ip );
			break;
		case 'IP-Info':
			$result = swm7_ip_info( $user_ip );
			break;
		case 'IpApi':
			$result = swm7_ipapi_geo( $user_ip );
			break;
		case 'Geobytes':
			$result = swm7_geobytes( $user_ip );
			break;
		default:
			$result = array( 'failed' => 'Unknown provider' );
			break;
	}

	if ( is_array( $result ) ) {
		if ( ! isset( $result['failed'] ) ) {
			set_transient( $transient_key, $result, DAY_IN_SECONDS );
		} else {
			set_transient( $transient_key, $result, 5 * MINUTE_IN_SECONDS );
		}
	}

	return $result;
}

/**
 * Performs synchronous remote telemetry lookup via the ip-api.com REST infrastructure.
 *
 * Dispatches an external HTTP socket request with a strict 5-second constraint execution ceiling,
 * extracts and parses the resulting structured JSON context stream, and processes multi-dimensional
 * topological tracking parameters including geographic coordinates, timezone vectors, Autonomous
 * System (AS) identifiers, and localized regional string matrices.
 *
 * @since 1.0.0
 * @see wp_remote_get
 * @see wp_remote_retrieve_response_code
 * @see wp_remote_retrieve_body
 * @see sanitize_text_field
 * @see wp_json_encode
 *
 * @param string $user_ip The validated target network host address to inspect.
 * @return array<string, string> Structured spatial telemetry profile mapping metadata strings and serialized GPS coordinate arrays, or failure flags.
 */
function swm7_ip_api( $user_ip ) {
	$str_info    = array();
	$geo_request = 'http://ip-api.com/json/' . $user_ip;

	$response = wp_remote_get( $geo_request, array( 'timeout' => 5 ) );

	if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ) {
		return array( 'failed' => 'HTTP Request failed (Provider: IP-API)' );
	}

	$body         = wp_remote_retrieve_body( $response );
	$country_info = json_decode( $body, true );

	if ( empty( $country_info ) || 'fail' === ( $country_info['status'] ?? '' ) ) {
		return array( 'failed' => 'No data (Provider: IP-API, User IP: ' . $user_ip . ')' );
	}

	$country_code = sanitize_text_field( $country_info['countryCode'] ?? '' );
	$country_name = sanitize_text_field( $country_info['country'] ?? '' );
	$region       = sanitize_text_field( $country_info['regionName'] ?? '' );
	$city         = sanitize_text_field( $country_info['city'] ?? '' );

	$str_info['country'] = $country_code .
		'<br>Country: ' . $country_name .
		'<br>Region: ' . $region .
		'<br>City: ' . $city;

	$str_info['provider']   = sanitize_text_field( $country_info['as'] ?? '' );
	$str_info['timezone']   = sanitize_text_field( $country_info['timezone'] ?? '' );
	$str_info['ip_address'] = $user_ip;

	$position           = array(
		'latitude'  => sanitize_text_field( $country_info['lat'] ?? '' ),
		'longitude' => sanitize_text_field( $country_info['lon'] ?? '' ),
	);
	$str_info['geo_ip'] = wp_json_encode( $position );

	return $str_info;
}

/**
 * Performs synchronous remote telemetry lookup via the ipinfo.io secure REST infrastructure.
 *
 * Dispatches an external HTTPS socket transaction constrained by a strict 5-second connection ceiling,
 * decodes the resulting structured JSON response layout, normalizes comma-delimited topological coordinate
 * strings into discrete spatial properties, and interfaces with the internal storage layer to resolve country
 * identities from raw network tokens.
 *
 * @since 1.0.0
 * @see wp_remote_get
 * @see wp_remote_retrieve_response_code
 * @see wp_remote_retrieve_body
 * @see swm7_country_name
 * @see sanitize_text_field
 * @see wp_json_encode
 *
 * @param string $user_ip The validated target network host address to inspect.
 * @return array<string, string> Structured spatial telemetry profile mapping metadata strings and serialized GPS coordinate arrays, or failure flags.
 */
function swm7_ip_info( $user_ip ) {
	$str_info    = array();
	$geo_request = 'https://ipinfo.io/' . $user_ip . '/json';

	$response = wp_remote_get( $geo_request, array( 'timeout' => 5 ) );

	if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ) {
		return array( 'failed' => 'HTTP Request failed (Provider: IP-Info)' );
	}

	$body         = wp_remote_retrieve_body( $response );
	$country_info = json_decode( $body, true );

	if ( empty( $country_info ) || isset( $country_info['error'] ) ) {
		return array( 'failed' => 'No data (Provider: IP-Info, User IP: ' . $user_ip . ')' );
	}

	$country_code = sanitize_text_field( $country_info['country'] ?? '' );

	$country_name = swm7_country_name( $country_code );
	$region       = sanitize_text_field( $country_info['region'] ?? '' );
	$city         = sanitize_text_field( $country_info['city'] ?? '' );

	$str_info['country'] = $country_code .
		'<br>Country: ' . $country_name .
		'<br>Region: ' . $region .
		'<br>City: ' . $city;

	$str_info['provider']   = sanitize_text_field( $country_info['org'] ?? '' );
	$str_info['timezone']   = sanitize_text_field( $country_info['timezone'] ?? '' );
	$str_info['ip_address'] = $user_ip;

	$loc = isset( $country_info['loc'] ) ? explode( ',', $country_info['loc'] ) : array();
	$lat = isset( $loc[0] ) ? sanitize_text_field( trim( $loc[0] ) ) : '';
	$lon = isset( $loc[1] ) ? sanitize_text_field( trim( $loc[1] ) ) : '';

	$position           = array(
		'latitude'  => $lat,
		'longitude' => $lon,
	);
	$str_info['geo_ip'] = wp_json_encode( $position );

	return $str_info;
}

/**
 * Performs synchronous remote telemetry lookup via the ipapi.co secure REST infrastructure.
 *
 * Initiates an external HTTPS socket pipeline with a strict 5-second operational execution timeout,
 * decodes the resulting structured JSON response matrix, extracts fine-grained regional coordinates
 * along with global timezone identifiers, and normalizes the parsed datasets into a standardized
 * tracking schema.
 *
 * @since 1.0.0
 * @see wp_remote_get
 * @see wp_remote_retrieve_response_code
 * @see wp_remote_retrieve_body
 * @see sanitize_text_field
 * @see wp_json_encode
 *
 * @param string $user_ip The validated target network host address to inspect.
 * @return array<string, string> Structured spatial telemetry profile mapping metadata strings and serialized GPS coordinate arrays, or failure flags.
 */
function swm7_ipapi_geo( $user_ip ) {
	$str_info    = array();
	$geo_request = 'https://ipapi.co/' . $user_ip . '/json/';

	$response = wp_remote_get( $geo_request, array( 'timeout' => 5 ) );

	if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ) {
		return array( 'failed' => 'HTTP Request failed (Provider: ipapi.co)' );
	}

	$body         = wp_remote_retrieve_body( $response );
	$country_info = json_decode( $body, true );

	if ( empty( $country_info ) || ! is_array( $country_info ) || empty( $country_info['country_code'] ) ) {
		return array( 'failed' => 'No data (Provider: ipapi.co, User IP: ' . $user_ip . ')' );
	}

	$country_code = sanitize_text_field( $country_info['country_code'] ?? '' );
	$country_name = sanitize_text_field( $country_info['country_name'] ?? '' );
	$region       = sanitize_text_field( $country_info['region'] ?? '' );
	$city         = sanitize_text_field( $country_info['city'] ?? '' );

	$str_info['country'] = $country_code .
		'<br>Country: ' . $country_name .
		'<br>Region: ' . $region .
		'<br>City: ' . $city;

	$str_info['provider'] = '';

	$str_info['timezone']   = sanitize_text_field( $country_info['timezone'] ?? '' );
	$str_info['ip_address'] = $user_ip;

	$lat = sanitize_text_field( $country_info['latitude'] ?? '' );
	$lon = sanitize_text_field( $country_info['longitude'] ?? '' );

	$position           = array(
		'latitude'  => $lat,
		'longitude' => $lon,
	);
	$str_info['geo_ip'] = wp_json_encode( $position );

	return $str_info;
}

/**
 * Performs synchronous remote telemetry lookup via the geobytes.com city details infrastructure.
 *
 * Dispatches an external HTTPS socket pipeline bounded by a strict 5-second constraint ceiling,
 * processes the resulting structured JSON response matrix, maps explicit provider-specific geographical
 * property keys into localized data vectors, and returns structured spatial telemetry parameters.
 *
 * @since 1.0.0
 * @see wp_remote_get
 * @see wp_remote_retrieve_response_code
 * @see wp_remote_retrieve_body
 * @see sanitize_text_field
 * @see wp_json_encode
 *
 * @param string $user_ip The validated target network host address to inspect.
 * @return array<string, string> Structured spatial telemetry profile mapping metadata strings and serialized GPS coordinate arrays, or failure flags.
 */
function swm7_geobytes( $user_ip ) {
	$str_info = array();

	$geo_request = 'https://geobytes.com/GetCityDetails?fqcn=' . $user_ip;

	$response = wp_remote_get( $geo_request, array( 'timeout' => 5 ) );

	if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ) {
		return array( 'failed' => 'HTTP Request failed (Provider: Geobytes)' );
	}

	$body         = wp_remote_retrieve_body( $response );
	$country_info = json_decode( $body, true );

	if ( empty( $country_info ) || is_null( $country_info ) || empty( $country_info['geobytesinternet'] ) ) {
		return array( 'failed' => 'No data (Provider: Geobytes, User IP: ' . $user_ip . ')' );
	}

	$country_code = sanitize_text_field( $country_info['geobytesinternet'] ?? '' );
	$country_name = sanitize_text_field( $country_info['geobytescountry'] ?? '' );
	$region       = sanitize_text_field( $country_info['geobytesregion'] ?? '' );
	$city         = sanitize_text_field( $country_info['geobytescity'] ?? '' );

	$str_info['country'] = $country_code .
		'<br>Country: ' . $country_name .
		'<br>Region: ' . $region .
		'<br>City: ' . $city;

	$str_info['provider']   = '';
	$str_info['ip_address'] = $user_ip;

	$lat = sanitize_text_field( $country_info['geobyteslatitude'] ?? '' );
	$lon = sanitize_text_field( $country_info['geobyteslongitude'] ?? '' );

	$position           = array(
		'latitude'  => $lat,
		'longitude' => $lon,
	);
	$str_info['geo_ip'] = wp_json_encode( $position );

	return $str_info;
}

/**
 * Resolves the full ISO country name from the internal persistent relational database using an explicit country code token.
 *
 * Prepares and executes a strict, low-level database abstraction layer transaction to safely isolate
 * the target relational schema, interrogates the custom countries dataset map to prevent telemetry mismatches,
 * and returns the processed textual name metric corresponding to the requested geographic boundary.
 *
 * @since 1.0.0
 * @see \wpdb::prepare()
 * @see \wpdb::get_var()
 *
 * @param string $country_code The standardized two-letter ISO country code identifier.
 * @return string|null The full geographic country name text string, or null if the mapping sequence returns no record match.
 */
function swm7_country_name( $country_code ) {
	global $wpdb;

	// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	$results = $wpdb->get_var(
		$wpdb->prepare(
			"SELECT `name` FROM {$wpdb->prefix}swm7_countries WHERE `code` = %s",
			$country_code
		)
	);
	// phpcs:enable

	return $results;
}
