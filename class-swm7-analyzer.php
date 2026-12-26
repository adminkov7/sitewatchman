<?php
/**
 * High-performance intrusion prevention and threat analysis engine for SiteWatchman Pro.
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
 * Web Application Firewall (WAF) and automated exploit mitigation orchestrator.
 *
 * Implements centralized request stream evaluation, double URL-decode normalization,
 * regex vulnerability signature matching, HTTP header anomaly detection, Forward-Confirmed
 * reverse DNS (FCrDNS) crawler verification, RFC 9421 Web Bot Auth validation, tiered
 * sliding-window rate limiting (flood protection), distributed credential pool defense
 * matrices, and ellipsoidal GPS-to-GeoIP distance validation.
 *
 * @since 1.0.0
 */
class Swm7_Analyzer {
	/**
	 * Request-level memory cache storing the resolved bot verification status.
	 *
	 * @var string|null
	 */
	private ?string $cached_bot_status = null;

	/**
	 * Text identifier capturing the description of the most recently matched exploit fingerprint.
	 *
	 * @var string
	 */
	private string $triggered_signature = '';

	/**
	 * Validated IPv4 or IPv6 network address targets assigned for active evaluation.
	 *
	 * @var string
	 */
	private string $target_ip = '0.0.0.0';

	/**
	 * Centralized structural Singleton coordinator caching the active class instance.
	 *
	 * @var \sitewatchman\swm7\Swm7_Analyzer|null
	 */
	private static ?Swm7_Analyzer $instance = null;

	/**
	 * Request density limit permitted within the tracked duration window.
	 *
	 * @var int
	 */
	private int $max_requests = 6;

	/**
	 * Temporal range lifespan constraints specified in seconds for tracking sliding traffic windows.
	 *
	 * @var int
	 */
	private int $interval_sec = 3;

	/**
	 * Explicit textual payload rejected screen message served during interception routines.
	 *
	 * @var string
	 */
	private string $block_message = 'SiteWatchman: Attack. Access denied.';

	/**
	 * Private constructor to block external initialization of the Singleton instance.
	 */
	private function __construct() {}

	/**
	 * Private clone configuration loop to prevent duplication of the active Singleton profile.
	 */
	private function __clone() {}

	/**
	 * Prevents external infrastructure components from deserializing the active object.
	 *
	 * Intercepts low-level execution calls and forces a system Exception block to keep
	 * the internal core state isolated from duplication vectors.
	 *
	 * @since 1.0.0
	 * @throws \Exception If an active serialization lifecycle transaction is intercepted.
	 * @return void
	 */
	public function __wakeup() {
		throw new \Exception( 'Cannot unserialize a singleton.' );
	}

	/**
	 * Returns the single centralized instantiation wrapper for the analyzer subsystem.
	 *
	 * Evaluates whether the global class reference object property is empty, provisions the
	 * single active coordinator record, and returns the persistent execution instance.
	 *
	 * @since 1.0.0
	 * @return \sitewatchman\swm7\Swm7_Analyzer The active centralized execution Singleton instance.
	 */
	public static function get_instance(): Swm7_Analyzer {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Compiles the multi-dimensional security compliance matrix of dynamic regex signatures.
	 *
	 * Interrogates persistent system settings to check enforcement rules, provisions active
	 * zero-day infrastructure defenses against exploit shell uploads or cache traversals, and returns
	 * grouped pattern vectors assigned for stream payload evaluation.
	 *
	 * @since 1.0.0
	 * @see get_option
	 *
	 * @return array<string, array{enabled: bool, rules: array<int, string>, label: string}> Grouped matrix of WAF signatures, state flags, and descriptive labels.
	 */
	private function swm7_get_rules_matrix(): array {
		$settings = get_option(
			'swm7_main_settings',
			array(
				'enable_anti_enum'      => 1,
				'enable_code_injection' => 1,
				'enable_header_anomaly' => 1,
			)
		);

		return array(
			'core_protection'  => array(
				'enabled' => true,
				'rules'   => array(
					// REAL DEFENSE: Anti-Leakage configuration file protection.
					'~\bwp-config\.(?>php|txt|bak|old)\b~i',

					// REAL DEFENSE: Anti-LFI Linux system file restriction.
					'~\betc/passwd\b~i',

					// REAL DEFENSE: Anti-Exfiltration environmental tokens protection.
					'~\b\.env\b~i',

					// REAL DEFENSE: Anti-Scraping git repository source code protection.
					'~\b\.git/config\b~i',

					// REAL DEFENSE: Anti-Download forgotten database backup dumps protection.
					'~\bdump\.sql\b~i',

					// REAL DEFENSE: Anti-Traversal directory path manipulation restriction.
					'~(?:\.\.\[/\\\\]|\.\./|\.\.\\\\)+~i',

					// REAL DEFENSE: Anti-Exploit cross-platform system config restriction.
					'~\b(?:proc|etc/shadow|boot\.ini|win\.ini)\b~i',

					// REAL DEFENSE: Anti-RCE dangerous PHP stream wrappers restriction.
					'~\b(?>ftp|file|data|zip|glob|phar)://~i',

					// REAL DEFENSE: Anti-Shell upload vector restriction.
					'~wp-content/uploads/.*\.php~i',

					// REAL DEFENSE: Anti-Execution cache vector restriction.
					'~wp-content/cache/.*\.php~i',
				),
				'label'   => 'Core System Protection & Anti-Shell Layer',
			),
			'anti_enumeration' => array(
				'enabled' => (bool) ( $settings['enable_anti_enum'] ?? 1 ),
				'rules'   => array(
					'~wp-json/wp/v2/users~i',
					'~\bauthor=\d+\b~i',
				),
				'label'   => 'Scan & Username Enumeration Protection',
			),
			'code_injection'   => array(
				'enabled' => (bool) ( $settings['enable_code_injection'] ?? 1 ),
				'rules'   => array(
					'~\beval\s*\(~i',
					'~\bbase64_decode\s*\(~i',
					'~\bpassthru\s*\(~i',
					'~\badd_action\s*\(~i',
					'~\bUNION\s+SELECT\b~i',
					'~<\s*script[^>]*>~i',
				),
				'label'   => 'SQL & Code Injection Protection',
			),
			'header_anomaly'   => array(
				'enabled' => (bool) ( $settings['enable_header_anomaly'] ?? 1 ),
				'rules'   => array(),
				'label'   => 'HTTP Header Anomaly Protection',
			),
			'bad_bots'         => array(
				'enabled' => true,
				'rules'   => array(
					// REAL DEFENSE: Mitigates automated security exploit tools including ir-sweep framework.
					'~\b(?:sqlmap|w3af|dirbuster|nikto|hydra|nmap|acunetix|ir-sweep|zgrab|masscan|curl|go-http-client)\b~i',
				),
				'label'   => 'Malicious Scanner Request',
			),
		);
	}

	/**
	 * Detect spoofed browser User-Agents and headless HTTP clients via header anomalies.
	 *
	 * Inspects missing Accept-Language headers on Mozilla/5.0 User-Agents and raw
	 * wildcard Accept (all media types) profiles while exempting verified crawlers, system
	 * endpoints, and legitimate same-origin browser fetch/XHR subrequests.
	 *
	 * @since 1.1.0
	 * @param string $label Optional. Descriptive rule group label.
	 * @return bool True if a header anomaly is detected, false otherwise.
	 */
	private function swm7_check_header_anomalies( string $label = '' ): bool {
		if ( empty( $label ) ) {
			$label = __( 'HTTP Header Anomaly Protection', 'sitewatchman' );
		}

		// 1. Exempt CLI execution and local/loopback traffic.
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || $this->swm7_is_local( $this->target_ip ) ) {
			return false;
		}

		// 2. Exempt verified search engines and soft-verified preview/uptime bots.
		$bot_status = $this->swm7_get_bot_status();
		if ( in_array( $bot_status, array( 'strict_verified', 'soft_verified' ), true ) ) {
			return false;
		}

		// 3. Exempt HEAD availability probes.
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		if ( 'HEAD' === $method ) {
			return false;
		}

		// 4. Exempt core WordPress background, AJAX, REST, and RSS endpoints.
		$request_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$exempt_paths = array(
			'/wp-cron.php',
			'/admin-ajax.php',
			'/wp-json/',
			'/feed/',
			'/robots.txt',
			'/sitemap',
		);

		foreach ( $exempt_paths as $path ) {
			if ( false !== stripos( $request_uri, $path ) ) {
				return false;
			}
		}

		// 5. Exempt internal WordPress HTTP API loopback requests.
		$user_agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		if ( 0 === stripos( $user_agent, 'WordPress/' ) ) {
			return false;
		}

		$accept          = isset( $_SERVER['HTTP_ACCEPT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_ACCEPT'] ) ) : '';
		$accept_language = isset( $_SERVER['HTTP_ACCEPT_LANGUAGE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_ACCEPT_LANGUAGE'] ) ) : '';

		// Extract Fetch Metadata headers sent by modern browsers.
		$sec_fetch_site = isset( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ) ) : '';
		$sec_fetch_mode = isset( $_SERVER['HTTP_SEC_FETCH_MODE'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_SEC_FETCH_MODE'] ) ) ) : '';
		$sec_fetch_dest = isset( $_SERVER['HTTP_SEC_FETCH_DEST'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_SEC_FETCH_DEST'] ) ) ) : '';

		// Rule A: Spoofed browser User-Agent (Mozilla/5.0) without Accept-Language header.
		if ( false !== stripos( $user_agent, 'Mozilla/5.0' ) && empty( $accept_language ) ) {
			// Allow legitimate same-origin background fetch/XHR calls from themes or plugins.
			if ( 'same-origin' === $sec_fetch_site && in_array( $sec_fetch_mode, array( 'cors', 'same-origin', 'no-cors' ), true ) ) {
				return false;
			}

			$this->triggered_signature = $label . ' (Spoofed Browser without Accept-Language)';
			return true;
		}

		// Rule B: Raw wildcard Accept (*/*) with no Accept-Language on standard frontend routes.
		if ( '*/*' === trim( $accept ) && empty( $accept_language ) ) {
			// Skip legitimate browser subresource or same-origin JS fetch() requests.
			if ( 'same-origin' === $sec_fetch_site || in_array( $sec_fetch_mode, array( 'cors', 'same-origin', 'no-cors' ), true ) ) {
				return false;
			}

			// Flag raw CLI/script scanners (no Sec-Fetch-* metadata) or top-level navigation anomalies.
			if ( empty( $sec_fetch_site ) || 'navigate' === $sec_fetch_mode || 'document' === $sec_fetch_dest ) {
				$this->triggered_signature = $label . ' (Wildcard Accept Scanner Profile)';
				return true;
			}
		}

		return false;
	}

	/**
	 * Configures operational network velocity thresholds, rejection text assets, and client host boundaries.
	 *
	 * Persists volumetric limits and temporal evaluation windows, cleans incoming target coordinates
	 * through strict semantic filters, and executes loopback subroutines to automatically bypass rate-limiting
	 * restrictions for validated private or internal subnets.
	 *
	 * @since 1.0.0
	 * @see Swm7_Analyzer::swm7_is_local()
	 *
	 * @param int    $max_requests  The volumetric capacity ceiling of permitted network requests within the window.
	 * @param int    $interval_sec  The temporal window duration tracking request density specified in seconds.
	 * @param string $block_message The raw text fallback string served to blocked clients during interception.
	 * @param string $target_ip     Optional. The sanitized host IP address originating the active connection loop.
	 * @return void
	 */
	public function swm7_configure( int $max_requests, int $interval_sec, string $block_message, string $target_ip = '' ): void {
		$this->cached_bot_status = null;
		$this->max_requests      = max( 0, $max_requests );
		$this->interval_sec      = max( 1, $interval_sec );
		$this->block_message     = sanitize_text_field( $block_message );
		$this->target_ip         = filter_var( $target_ip, FILTER_VALIDATE_IP ) ? $target_ip : '0.0.0.0';

		if ( $this->swm7_is_local( $this->target_ip ) ) {
			$this->max_requests = 0;
		}
	}

	/**
	 * Returns the descriptive classification label assigned to the last intercepted threat profile.
	 *
	 * Extracts and returns the persistent textual signature metric recorded inside the internal
	 * property space during malicious footprint matches.
	 *
	 * @since 1.0.0
	 * @return string The character descriptor identifier explaining the caught threat vector pattern.
	 */
	public function get_summary(): string {
		return $this->triggered_signature;
	}

	/**
	 * Normalize an IP address to its rate-limiting bucket (/32 for IPv4, /64 for IPv6).
	 *
	 * Prevents attackers from bypassing flood limits by rotating through thousands
	 * of addresses within a single /64 IPv6 allocation.
	 *
	 * @since 1.1.0
	 * @param string $ip Raw client IPv4 or IPv6 address.
	 * @return string Normalized IPv4 address or IPv6 /64 CIDR prefix.
	 */
	private function swm7_get_rate_limit_subnet( string $ip ): string {
		if ( false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			$packed = inet_pton( $ip );
			if ( false !== $packed && 16 === strlen( $packed ) ) {
				// Zero out the lower 64 bits (interface identifier) to group by /64 network prefix.
				$masked  = substr( $packed, 0, 8 ) . str_repeat( "\0", 8 );
				$network = inet_ntop( $masked );
				if ( false !== $network ) {
					return $network . '/64';
				}
			}
		}

		return $ip;
	}

	/**
	 * Check request rate against sliding-window flood thresholds.
	 *
	 * Exempts logged-in users, system/AJAX/REST endpoints, and browser favicon probes.
	 * Applies a dedicated 30 req/60s bucket for soft-verified preview/uptime bots
	 * and enforces the configured per-minute threshold (grouped by /64 on IPv6)
	 * for unverified visitors.
	 *
	 * @since 1.1.0
	 * @param int $max_requests Maximum allowed requests per 60-second window. Default 20.
	 * @return bool True if rate limit is exceeded, false otherwise.
	 */
	public function swm7_check_flood( int $max_requests = 20 ): bool {
		// 1. Exempt WP-CLI and local/server loopback requests.
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || $this->swm7_is_local( $this->target_ip ) ) {
			return false;
		}

		// 2. Exempt logged-in users.
		if ( function_exists( 'is_user_logged_in' ) && is_user_logged_in() ) {
			return false;
		}

		// 3. Exempt service and background requests to prevent false positives on single page loads.
		$request_uri  = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$exempt_paths = array(
			'/favicon.ico',
			'/wp-cron.php',
			'/admin-ajax.php',
			'/wp-json/',
		);

		foreach ( $exempt_paths as $path ) {
			if ( false !== stripos( $request_uri, $path ) ) {
				return false;
			}
		}

		$bot_status = $this->swm7_get_bot_status();

		// Strict-verified crawlers (FCrDNS confirmed) bypass rate limits.
		if ( 'strict_verified' === $bot_status ) {
			return false;
		}

		$bucket_key = $this->swm7_get_rate_limit_subnet( $this->target_ip );
		$bucket_md5 = md5( $bucket_key );
		$now        = time();
		$window     = 60;

		// Soft-verified bots (link-preview crawlers, uptime monitors, unverified web-bot-auth)
		// receive a dedicated 30 requests per 60 seconds window.
		if ( 'soft_verified' === $bot_status ) {
			$transient_name = 'swm7_fl_soft_' . $bucket_md5;
			$limit          = 30;
			$label          = __( 'Soft-Verified Bot Rate Limit Exceeded', 'sitewatchman' );
		} else {
			$transient_name = 'swm7_fl_' . $bucket_md5;
			$limit          = max( 1, absint( $max_requests ) );
			$label          = __( 'Flood / Rapid Request Rate Limit', 'sitewatchman' );
		}

		$timestamps = get_transient( $transient_name );
		if ( ! is_array( $timestamps ) ) {
			$timestamps = array();
		}

		// Keep only timestamps within the active 60-second sliding window.
		$timestamps = array_values(
			array_filter(
				$timestamps,
				static function ( $ts ) use ( $now, $window ) {
					return ( $now - (int) $ts ) < $window;
				}
			)
		);

		$timestamps[] = $now;
		set_transient( $transient_name, $timestamps, $window );

		if ( count( $timestamps ) > $limit ) {
			$this->triggered_signature = $label . ' (' . count( $timestamps ) . '/' . $limit . ' req/min)';
			return true;
		}

		return false;
	}

	/**
	 * Scans raw request contexts against compiled defense regex matrices with anti-evasion decoding.
	 *
	 * Bypasses cron jobs, administrators, and local loopback addresses; rejects spoofed search engine
	 * crawlers failing FCrDNS validation; executes iterative cascading `rawurldecode` loops (up to 5 passes)
	 * to neutralize Double URL Encoding evasion; and matches normalized URI and User-Agent streams
	 * against active WAF exploit signatures and HTTP header anomaly rules.
	 *
	 * @since 1.0.0
	 * @see Swm7_Analyzer::swm7_get_bot_status()
	 * @see Swm7_Analyzer::swm7_get_rules_matrix()
	 * @see Swm7_Analyzer::swm7_check_header_anomalies()
	 * @see current_user_can()
	 *
	 * @return bool True if a malicious exploit fingerprint, spoofed bot, or banned pattern is matched, false otherwise.
	 */
	public function swm7_check_payload(): bool {
		$cron_uri = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		if ( ! empty( $cron_uri ) && false !== strpos( $cron_uri, '/wp-cron.php' ) ) {
			return false;
		}

		if ( current_user_can( 'manage_options' ) ) {
			return false;
		}

		if ( $this->swm7_is_local( $this->target_ip ) ) {
			return false;
		}

		// phpcs:disable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Inspected raw infrastructure variables before mitigation routing.
		$request_uri  = isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
		$query_string = isset( $_SERVER['QUERY_STRING'] ) ? wp_unslash( $_SERVER['QUERY_STRING'] ) : '';
		$user_agent   = isset( $_SERVER['HTTP_USER_AGENT'] ) ? wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) : '';
		// phpcs:enable

		// Immediately reject bots claiming to be major search engines that fail FCrDNS verification.
		$raw_ua_sanitized = sanitize_text_field( $user_agent );
		if ( 'spoofed' === $this->swm7_get_bot_status( $raw_ua_sanitized ) ) {
			$this->triggered_signature = 'Fake Search Engine Bot (Spoofed User-Agent)';
			return true;
		}

		$raw_context   = $request_uri . ' ' . $query_string;
		$uri_context   = '';
		$decoded_ua    = '';
		$max_recursion = 5;

		/*
		 * REAL DEFENSE: Mitigates Double URL Encoding bypass vectors.
		 * Cascade-decode the URI context until the string topology stops shifting.
		 */
		while ( $raw_context !== $uri_context && $max_recursion > 0 ) {
			$uri_context = $raw_context;
			$raw_context = rawurldecode( $raw_context );
			--$max_recursion;
		}
		$uri_context = mb_strtolower( $uri_context, 'UTF-8' );

		// Reset recursion tracker for User-Agent component normalization.
		$max_recursion = 5;
		while ( $user_agent !== $decoded_ua && $max_recursion > 0 ) {
			$decoded_ua = $user_agent;
			$user_agent = rawurldecode( $user_agent );
			--$max_recursion;
		}
		$user_agent = mb_strtolower( $user_agent, 'UTF-8' );

		$matrix = $this->swm7_get_rules_matrix();

		foreach ( $matrix as $key => $group ) {
			if ( empty( $group['enabled'] ) || empty( $group['rules'] ) ) {
				continue;
			}

			foreach ( $group['rules'] as $regex ) {
				if ( 'bad_bots' === $key && preg_match( $regex, $user_agent ) ) {
					$this->triggered_signature = $group['label'] . ' (User-Agent)';
					return true;
				}

				if ( 'bad_bots' !== $key && preg_match( $regex, $uri_context ) ) {
					$this->triggered_signature = $group['label'] . ' (URI Vector)';
					return true;
				}
			}
		}

		if ( ! empty( $matrix['header_anomaly']['enabled'] ) ) {
			if ( $this->swm7_check_header_anomalies( $matrix['header_anomaly']['label'] ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Detects single-source credential exhaustion patterns by auditing failed authentication metrics.
	 *
	 * Interrogates non-blocking tracking transient counters, falls back to an explicit aggregated
	 * database query counting rows flagged with failure states within the temporary window threshold,
	 * caches the computed tally, and validates if single-host authentication limits are violated.
	 *
	 * @since 1.0.0
	 * @see get_transient
	 * @see set_transient
	 * @see \wpdb::get_var()
	 *
	 * @return bool True if the volume of localized failed login attempts breaches active velocity limits, false otherwise.
	 */
	public function swm7_check_brute_force(): bool {
		global $wpdb;
		$cache_key = 'swm7_bf_' . md5( $this->target_ip );
		$count     = get_transient( $cache_key );

		if ( false === $count ) {
			$time = gmdate( 'Y-m-d H:i:s', time() - $this->interval_sec );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$count = (int) $wpdb->get_var(
				$wpdb->prepare(
					"SELECT COUNT(*) FROM {$wpdb->prefix}swm7_visitors WHERE status = 'failed' AND SUBSTRING_INDEX( user_ip, '<br>', 1 ) = %s AND time_visit >= %s",
					$this->target_ip,
					$time
				)
			);
			set_transient( $cache_key, $count, $this->interval_sec );
		}
		return ( $count >= $this->max_requests );
	}

	/**
	 * Analyzes distributed authentication logs to detect and mitigate multi-source botnet attacks.
	 *
	 * Queries the visitor database using distinct IP boundaries to calculate unique host exhaustion
	 * profiles within a 10-minute sliding window, and dynamically spawns a global 1-hour transient
	 * lock activating the mandatory anti-bot checkbox layer if threshold matrices are breached.
	 *
	 * @since 1.0.0
	 * @see get_transient
	 * @see set_transient
	 * @see \wpdb::get_var()
	 * @return void
	 */
	public function swm7_check_pool_brute_force(): void {
		global $wpdb;

		if ( get_transient( 'swm7_global_captcha_active' ) ) {
			return;
		}

		$time_limit = gmdate( 'Y-m-d H:i:s', time() - 600 );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$unique_ips = (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(DISTINCT SUBSTRING_INDEX(user_ip, '<br>', 1))
				FROM {$wpdb->prefix}swm7_visitors
				WHERE status = %s
				AND time_visit >= %s",
				'failed',
				$time_limit
			)
		);

		if ( $unique_ips >= 5 ) {
			$expiry_time = time() + 3600;
			set_transient( 'swm7_global_captcha_active', $expiry_time, 3600 );
		}
	}

	/**
	 * Termines the active request stream by issuing a severe 403 HTTP status header.
	 *
	 * Clears the active output buffers, injects headers to prevent client-side content caching,
	 * and executes the core WordPress termination routine to output an explicitly escaped rejection
	 * message, immediately dropping the connection lifecycle.
	 *
	 * @since 1.0.0
	 * @see status_header
	 * @see nocache_headers
	 * @see wp_die
	 * @return void
	 */
	public function swm7_block_request(): void {
		status_header( 403 );
		nocache_headers();
		wp_die( esc_html( $this->block_message ), 'Access Denied', array( 'response' => 403 ) );
	}

	/**
	 * Analyzes spatial deviations between provider GeoIP parameters and high-precision hardware GPS data.
	 *
	 * Queries the data log for coordinate pairs, calculates ellipsoidal distance deviations on the
	 * Earth's surface via haversine subroutines, evaluates metrics against a strict 150 km protection
	 * threshold, and logs a signature vector to activate blocking loops if location spoofing (VPN/Proxy) is met.
	 *
	 * @since 1.0.0
	 * @see Swm7_Analyzer::swm7_calculate_distance()
	 * @see \wpdb::get_row()
	 *
	 * @param int $row_id Unique primary database key identifier matching the current log entry row.
	 * @return bool True if spatial coordinate divergence breaches the safety boundary threshold, false otherwise.
	 */
	public function swm7_check_geo_spoofing( int $row_id ): bool {
		global $wpdb;

		if ( ! $row_id ) {
			return false;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$coords = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT provider_lat, provider_lon, user_lat, user_lon FROM {$wpdb->prefix}swm7_visitors WHERE id = %d",
				absint( $row_id )
			),
			ARRAY_A
		);

		if ( ! $coords ) {
			return false;
		}

		// If one of the coordinate pairs is not populated (for example, if GPS is disabled), analysis is not possible.
		if ( is_null( $coords['provider_lat'] ) || is_null( $coords['user_lat'] ) ) {
			return false;
		}

		$p_lat = (float) $coords['provider_lat'];
		$p_lon = (float) $coords['provider_lon'];
		$u_lat = (float) $coords['user_lat'];
		$u_lon = (float) $coords['user_lon'];

		// We calculate the distance between the points in kilometers.
		$distance_km = $this->swm7_calculate_distance( $p_lat, $p_lon, $u_lat, $u_lon );

		// Safety threshold (150 kilometers). Accounts for the margin of error of mobile network base stations.
		$allowed_threshold_km = 150.0;

		if ( $distance_km > $allowed_threshold_km ) {
			$this->triggered_signature = sprintf( 'Geo-Spoofing / VPN detected (Distance deviation: %d km)', (int) $distance_km );
			return true;
		}

		return false;
	}

	/**
	 * Computes the great-circle distance between two spherical points using the Haversine formula.
	 *
	 * Transforms decimal degree parameters into radian metrics, calculates the trigonometric
	 * haversine alpha variance across latitudinal and longitudinal deltas, computes the angular
	 * distance, and scales results against the mean Earth radius constant to return metrics in kilometers.
	 *
	 * @since 1.0.0
	 *
	 * @param float $lat1 Latitude coordinate value assigned to the starting location point.
	 * @param float $lon1 Longitude coordinate value assigned to the starting location point.
	 * @param float $lat2 Latitude coordinate value assigned to the destination target point.
	 * @param float $lon2 Longitude coordinate value assigned to the destination target point.
	 * @return float Calculated ellipsoidal line distance interval measured explicitly in kilometers.
	 */
	private function swm7_calculate_distance( float $lat1, float $lon1, float $lat2, float $lon2 ): float {
		// The Earth's mean radius in kilometers.
		$earth_radius_km = 6371.0;

		// We convert degrees to radians for trigonometric calculations.
		$rad_lat1 = deg2rad( $lat1 );
		$rad_lon1 = deg2rad( $lon1 );
		$rad_lat2 = deg2rad( $lat2 );
		$rad_lon2 = deg2rad( $lon2 );

		// Difference between coordinate deltas.
		$delta_lat = $rad_lat2 - $rad_lat1;
		$delta_lon = $rad_lon2 - $rad_lon1;

		// We apply the mathematical haversine formula.
		$haversine_alpha = sin( $delta_lat / 2 ) * sin( $delta_lat / 2 ) +
			cos( $rad_lat1 ) * cos( $rad_lat2 ) *
			sin( $delta_lon / 2 ) * sin( $delta_lon / 2 );

		$haversine_c = 2 * atan2( sqrt( $haversine_alpha ), sqrt( 1 - $haversine_alpha ) );

		return $earth_radius_km * $haversine_c;
	}

	/**
	 * Evaluates host parameters to determine if the connection originates from a private network or the server itself.
	 *
	 * Compares incoming targets against loopback addresses, private/reserved ranges, the active server IP,
	 * and the resolved host IP to prevent self-blocking on loopback HTTP requests.
	 *
	 * @since 1.0.0
	 * @see filter_var
	 *
	 * @param string $ip The host IP address string designated for network environment analysis.
	 * @return bool True if the connection matches a local, private, or self-originated infrastructure loop, false otherwise.
	 */
	private function swm7_is_local( string $ip ): bool {
		if ( '127.0.0.1' === $ip || '::1' === $ip || '0.0.0.0' === $ip ) {
			return true;
		}

		$is_public = filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
		if ( false === $is_public ) {
			return true;
		}

		// Check against the web server's own network interface IP.
		$server_addr = isset( $_SERVER['SERVER_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_ADDR'] ) ) : '';
		if ( ! empty( $server_addr ) && $ip === $server_addr ) {
			return true;
		}

		// Check against the cached DNS IP of the site's own domain (for shared hosting / NAT loopback).
		$site_host = wp_parse_url( home_url(), PHP_URL_HOST );
		if ( ! empty( $site_host ) ) {
			$cache_key = 'swm7_host_ip_' . md5( $site_host );
			$host_ip   = get_transient( $cache_key );

			if ( false === $host_ip ) {
				$resolved = gethostbyname( $site_host );
				$host_ip  = ( $resolved !== $site_host && filter_var( $resolved, FILTER_VALIDATE_IP ) ) ? $resolved : '';
				set_transient( $cache_key, $host_ip, 12 * HOUR_IN_SECONDS );
			}

			if ( ! empty( $host_ip ) && $ip === $host_ip ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Determine bot verification status using a three-tier pipeline:
	 * 1. RFC 9421 Web Bot Auth headers (soft-verified until full JWKS Ed25519 check).
	 * 2. Forward-Confirmed Reverse DNS (FCrDNS) for major search engines.
	 * 3. Soft-verified allowlist for link-preview bots and uptime monitors.
	 *
	 * @since 1.1.0
	 *
	 * @param string $user_agent Optional. Sanitized HTTP User-Agent string.
	 * @return string Verification status: 'strict_verified', 'soft_verified', 'spoofed', or 'none'.
	 */
	private function swm7_get_bot_status( string $user_agent = '' ): string {
		if ( null !== $this->cached_bot_status ) {
			return $this->cached_bot_status;
		}

		// Tier 1: RFC 9421 Web Bot Auth structural check.
		// Downgraded to 'soft_verified' (rate-limited at 30 req/60s) until cryptographic
		// Ed25519 signature + JWKS keyid + created/expires verification is performed.
		$sig_agent = isset( $_SERVER['HTTP_SIGNATURE_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_SIGNATURE_AGENT'] ) ) : '';
		$signature = isset( $_SERVER['HTTP_SIGNATURE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_SIGNATURE'] ) ) : '';
		$sig_input = isset( $_SERVER['HTTP_SIGNATURE_INPUT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_SIGNATURE_INPUT'] ) ) : '';

		if ( ! empty( $sig_agent ) && ! empty( $signature ) && false !== strpos( $sig_input, 'tag="web-bot-auth"' ) ) {
			$this->cached_bot_status = 'soft_verified';
			return $this->cached_bot_status;
		}

		// Populate User-Agent from request headers if not passed explicitly.
		if ( empty( $user_agent ) ) {
			$user_agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		}

		// Tier 2: Check against known legitimate crawler User-Agent whitelist.
		if ( empty( $user_agent ) ) {
			$this->cached_bot_status = 'none';
			return $this->cached_bot_status;
		}

		$allowed_bots_regex = '~\b(?:' .
			'Googlebot|Google-InspectionTool|Google-Lens|GoogleOther|Storebot-Google|APIs-Google|FeedFetcher-Google|Google-Site-Verification|Google-Read-Aloud|Mediapartners-Google|AdsBot-Google|' .
			'YandexBot|YandexImages|YandexMetrika|YandexDirect|YandexAccessibilityBot|YandexRenderResourcesBot|YandexMobileBot|YandexFavicons|' .
			'Bingbot|msnbot|DuckDuckBot|Applebot|Baiduspider|PetalBot|Mail\.RU_Bot|SeznamBot|Qwantify|Slurp|Sogou|' .
			'OAI-SearchBot|ChatGPT-User|PerplexityBot|ClaudeBot|' .
			'TelegramBot|WhatsApp|Viber|vkShare|Twitterbot|facebookexternalhit|LinkedInBot|Discordbot|Slackbot|Pinterestbot|' .
			'Feedly|FreshRSS|Tiny Tiny RSS|W3C_Validator|' .
			'UptimeRobot|Pingdom|StatusCake|BetterUptime|Site24x7|HetrixTools|OhDear|Let\'s Encrypt|WP-WebRTC2-client' .
			')\b~i';

		if ( ! preg_match( $allowed_bots_regex, $user_agent ) ) {
			$this->cached_bot_status = 'none';
			return $this->cached_bot_status;
		}

		// Tier 3: Perform FCrDNS verification for major search engines.
		$this->cached_bot_status = $this->swm7_verify_bot_dns( $user_agent );
		return $this->cached_bot_status;
	}

	/**
	 * Verifies search engine crawlers via Forward-Confirmed reverse DNS (FCrDNS) with transient caching.
	 *
	 * Performs a two-step authenticity check against official search engine domain suffixes:
	 * 1. Resolves the PTR record for the client IP (`gethostbyaddr`) and verifies that the
	 *    hostname ends with an authorized crawler domain (e.g., `.googlebot.com`, `.yandex.ru`).
	 * 2. Confirms forward DNS resolution (`A` or `AAAA` records) back to the exact originating IP.
	 * Caches verified results for 72 hours and spoofed attempts for 24 hours to minimize DNS latency.
	 * Whitelisted preview and monitoring bots without uniform rDNS zones receive 'soft_verified' status.
	 *
	 * @since 1.0.0
	 * @see Swm7_Analyzer::swm7_confirm_forward_dns()
	 * @see Swm7_Analyzer::swm7_is_local()
	 * @see get_transient()
	 * @see set_transient()
	 *
	 * @param string $user_agent Sanitized HTTP User-Agent string.
	 * @return string Verification verdict: 'strict_verified', 'soft_verified', or 'spoofed'.
	 */
	private function swm7_verify_bot_dns( string $user_agent ): string {
		$rdns_bots = array(
			'Googlebot'             => array( '.googlebot.com', '.google.com' ),
			'Google-InspectionTool' => array( '.googlebot.com', '.google.com' ),
			'GoogleOther'           => array( '.googlebot.com', '.google.com' ),
			'AdsBot-Google'         => array( '.googlebot.com', '.google.com' ),
			'Mediapartners-Google'  => array( '.googlebot.com', '.google.com' ),
			'Yandex'                => array( '.yandex.ru', '.yandex.net', '.yandex.com' ),
			'Bingbot'               => array( '.search.msn.com' ),
			'msnbot'                => array( '.search.msn.com' ),
			'Applebot'              => array( '.applebot.apple.com' ),
			'DuckDuck'              => array( '.duckduckgo.com' ),
			'Baiduspider'           => array( '.baidu.com', '.baidu.jp' ),
			'PetalBot'              => array( '.petalsearch.com', '.aspiegel.com' ),
			'Mail.RU'               => array( '.mail.ru' ),
		);

		$matched_suffixes = null;
		foreach ( $rdns_bots as $bot_key => $suffixes ) {
			if ( false !== stripos( $user_agent, $bot_key ) ) {
				$matched_suffixes = $suffixes;
				break;
			}
		}

		// Whitelisted preview/monitoring bot without strict rDNS suffix.
		if ( null === $matched_suffixes ) {
			return 'soft_verified';
		}

		// Local/private IPs cannot be resolved via public rDNS.
		if ( $this->swm7_is_local( $this->target_ip ) ) {
			return 'strict_verified';
		}

		$cache_key = 'swm7_bot_dns_' . md5( $this->target_ip );
		$cached    = get_transient( $cache_key );
		if ( false !== $cached ) {
			return ( 1 === (int) $cached ) ? 'strict_verified' : 'spoofed';
		}

		$is_authentic = false;
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Suppress DNS lookup warnings on malformed PTR records.
		$hostname = @gethostbyaddr( $this->target_ip );

		if ( ! empty( $hostname ) && $hostname !== $this->target_ip ) {
			$hostname_lower = strtolower( rtrim( $hostname, '.' ) );

			foreach ( $matched_suffixes as $suffix ) {
				if ( substr( $hostname_lower, -strlen( $suffix ) ) === $suffix ) {
					$is_authentic = $this->swm7_confirm_forward_dns( $hostname, $this->target_ip );
					break;
				}
			}
		}

		$ttl = $is_authentic ? 72 * HOUR_IN_SECONDS : 24 * HOUR_IN_SECONDS;
		set_transient( $cache_key, $is_authentic ? 1 : 0, $ttl );

		return $is_authentic ? 'strict_verified' : 'spoofed';
	}

	/**
	 * Confirms that a reverse-resolved hostname points back to the originating IPv4 or IPv6 address.
	 *
	 * @since 1.0.0
	 * @param string $hostname  Reverse-resolved domain name.
	 * @param string $target_ip Originating client IPv4 or IPv6 address.
	 * @return bool True if forward DNS matches $target_ip, false otherwise.
	 */
	private function swm7_confirm_forward_dns( string $hostname, string $target_ip ): bool {
		if ( false !== filter_var( $target_ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			if ( function_exists( 'dns_get_record' ) ) {
				// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				$records = @dns_get_record( $hostname, DNS_AAAA );
				if ( is_array( $records ) ) {
					$target_packed = inet_pton( $target_ip );
					foreach ( $records as $record ) {
						if ( ! empty( $record['ipv6'] ) && inet_pton( $record['ipv6'] ) === $target_packed ) {
							return true;
						}
					}
				}
			}
			return false;
		}

		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$resolved_ip = @gethostbyname( $hostname );
		return ( $resolved_ip === $target_ip );
	}
}
