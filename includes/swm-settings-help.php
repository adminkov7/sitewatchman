<?php
/**
 * Description: Contextual multi-tab help structure for the plugin Configuration screen.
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
 * Provisions and registers the multi-tab contextual help interface infrastructure within the plugin settings screen.
 *
 * Validates the operational state of the current administration screen wrapper instance, aggregates comprehensive
 * multi-dimensional architectural documentation, policy matrices, and threat mitigation breakdowns, and injects
 * localized structural help datasets into the user interface to deliver granular, low-level administrator configuration guidance.
 *
 * @since 1.0.0
 * @see \WP_Screen::add_help_tab()
 *
 * @param \WP_Screen $screen The current active admin structural screen orchestration object.
 * @return void
 */
function swm7_register_settings_help_tabs( $screen ) {
	if ( ! $screen instanceof \WP_Screen ) {
		return;
	}

	// Tab 1: General Overview.
	$screen->add_help_tab(
		array(
			'id'      => 'swm7_set_overview',
			'title'   => 'Configuration Guide',
			'content' => '<p>Configure the behavioral thresholds and core security mechanics of the <strong>SiteWatchman</strong> intrusion prevention system (IPS) to establish solid server-side security rules.</p>',
		)
	);

	// Tab 2: Chapter 1.
	$screen->add_help_tab(
		array(
			'id'      => 'swm7_set_ch1',
			'title'   => 'Chapter 1: WAF Engine',
			'content' => '<h3>Behavior & Attack Analyzer (IPS / WAF)</h3>
				<p>This core shield evaluates incoming client streams before WordPress finishes loading to prevent server overhead during severe flood events:</p>
				<ul>
					<li><strong>Attack Analyzer Checkbox:</strong> Activates the core Web Application Firewall (WAF) signature engine and behavioral analysis patterns.</li>
					<li><strong>Flood Limit (req/min):</strong> Page flood protection — specifies the maximum number of page views per 60-second sliding window allowed for a single unauthenticated guest visitor (default: <code>20</code>). Logged-in users, FCrDNS-verified search engines, and background browser probes (<code>/favicon.ico</code>, <code>/admin-ajax.php</code>, <code>/wp-json/</code>) are automatically exempt, while soft-verified preview/uptime bots receive a dedicated <code>30 req/min</code> bucket (grouped by <code>/64</code> on IPv6).</li>
					<li><strong>Brute-Force Limit (attempts):</strong> Login protection — specifies the maximum number of consecutive failed login attempts allowed from a single IP address before triggering an automated ban (default: <code>5</code>).</li>
					<li><strong>Brute-Force Window (sec):</strong> Login protection — the time interval in seconds used to count failed login attempts (default: <code>2</code>). If a host exceeds the Brute-Force Limit within this window (or exceeds the Flood Limit within 60 seconds), the firewall deploys a 3-day database block, adds an automated <code>.htaccess</code> IP ban, and intercepts the request with a hard <code>403 Forbidden</code> block.</li>
					<li><strong>Anti-Enumeration Protection:</strong> Activates targeted filtering against automated reconnaissance, scanning of sensitive REST API endpoints, and aggressive username enumeration techniques (including blocking unauthorized queries to <code>wp-json/wp/v2/users</code>, oEmbed provider discovery signatures, and traditional <code>author=\d*</code> URL manipulations).</li>
					<li><strong>Code Injection Protection:</strong> Deploys a deep signature-matching layer that inspects request streams for dangerous input strings, effectively neutralizing SQL Injections (SQLi), Cross-Site Scripting (XSS) tags, and remote code execution attempts by blocking patterns like <code>eval()</code>, <code>base64_decode</code>, <code>passthru()</code>, and system commands.</li>
					<li><strong>HTTP Header Anomaly Protection:</strong> Performs structural inspection of incoming HTTP request headers to catch headless vulnerability scanners and automated scripts (Go, Python, C#, curl) that spoof standard browser User-Agents (<code>Mozilla/5.0</code>) while omitting mandatory browser headers such as <code>Accept-Language</code> or sending raw wildcard <code>Accept: */*</code> headers on standard frontend routes. Verified search engine crawlers (Google, Yandex, Bing), social preview bots, and internal WordPress endpoints (<code>wp-json</code>, <code>wp-cron.php</code>, <code>admin-ajax.php</code>) are automatically whitelisted.</li>
					<li><strong>Core Architecture & Concept:</strong> The module is designed as a hybrid <code>IPS/WAF</code> security system. It combines three threat detection methodologies:
						<br>1. Signature-based analysis <code>WAF</code> — scans request payloads for known malicious patterns.
						<br>2. Structural header analysis <code>Header Anomaly</code> — identifies synthetic client profiles typical of automated exploit tools.
						<br>3. Behavioral analysis <code>Rate Limiting / Flood Protection</code> — monitors request frequency and defends against <code>Brute-Force</code> password-guessing attacks.
						The plugin utilizes the Singleton pattern <code>get_instance()</code> to ensure a centralized session control point. It implements a two-tier mitigation system: logging the violation to the database (a 3-day JSON-based ban) and physically cutting off access at the web server level via automated modifications to the <code>.htaccess</code> file.</li>
				</ul>',
		)
	);

	// Tab 3: Chapter 2.
	$screen->add_help_tab(
		array(
			'id'      => 'swm7_set_ch2',
			'title'   => 'Chapter 2: Service options',
			'content' => '<h3>Service options</h3>
				<p>Manage logs density to maintain fast queries performance:</p>
				<ul>
					<li><strong>Duration log entries:</strong> Determines how long your server retains connection history. To prevent massive <code>wp_visitors</code> database bloat on high-traffic sites, set a reasonable limit (e.g., 30 to 120 days). Set to <code>0</code> to bypass cleanup and keep logs indefinitely.</li>
					<li><strong>WebSite visit sound signal:</strong> Enable sound notifications for administration panel on a new user visit.</li>
					<li><strong>Exact GPS Tracking:</strong> Request precise browser geolocation (requires HTTPS and user permission).</li>
				</ul>',
		)
	);

	// Tab 4: Chapter 3.
	$screen->add_help_tab(
		array(
			'id'      => 'swm7_set_ch3',
			'title'   => 'Chapter 3: Console Security',
			'content' => '<h3>PHP Web Console Cryptography</h3>
				<p>Maintain proper authentication keys for code evaluations:</p>
				<ul>
					<li><strong>Console Secret Key:</strong> A cryptographic plain-text signature token required to authorize isolated execution blocks inside the developer console. Click <strong>Generate New</strong> to refresh this token on the fly. Keep this key confidential.</li>
				</ul>',
		)
	);

	// Tab 5: Chapter 4.
	$screen->add_help_tab(
		array(
			'id'      => 'swm7_set_ch4',
			'title'   => 'Chapter 4: WHOIS Geolocation',
			'content' => '<h3>Geolocation Framework (WHO-IS Services)</h3>
				<p>Choose your preferred provider for coordinate routing and regional parsing:</p>
				<ul>
					<li><strong>None:</strong> Bypasses external socket requests. Geodata tracking is completely disabled.</li>
					<li><strong>IP-API / IP-Info:</strong> High-precision global REST telemetry mapping networks. Highly recommended for accurate bot blocking.</li>
					<li><strong>SxGeo / Geobytes:</strong> Balanced mid-tier networks for localized tracking.</li>
				</ul>',
		)
	);

	// Tab 6: Conclusion.
	$screen->add_help_tab(
		array(
			'id'      => 'swm7_set_conclusion',
			'title'   => 'Conclusion',
			'content' => '<h3>Security Recommendations</h3>
				<p>Do not set the WAF requests limit too low to avoid blocking valid administrators or aggressive themes assets loading. Test settings thoroughly, keep your console secret key updated, and maintain a safe server environment!</p>',
		)
	);
	// Help sidebars are optional.
	$screen->set_help_sidebar(
		'<p><strong>Service:</strong></p>' .
		"<p><a href='https://wordpress.org/plugins/sitewatchman' target='_blank'>WordPress repository</a></p>" .
		"<p><a href='https://adminkov.bcr.by/support/' target='_blank'>Download version Pro</a></p>" .
		"<a href='https://adminkov.bcr.by/doc/swm7_doc/index.html' target='_blank'>Documentation</a>"
	);
}
