<?php
/**
 * Description: Contextual multi-tab help structure for the main Visitors monitoring screen.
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
 * Provisions and registers the structured multi-tab contextual help interface and sidebar infrastructure within the main Visitors dashboard.
 *
 * Validates the operational state of the current administration screen instance, aggregates comprehensive
 * architectural documentation, filtering vectors, security matrix layouts, and threat mitigation breakdowns,
 * and injects localized help datasets along with external resource links into the user interface to deliver
 * granular system guidance.
 *
 * @since 1.0.0
 * @see \WP_Screen::add_help_tab()
 * @see \WP_Screen::set_help_sidebar()
 *
 * @param \WP_Screen $screen The current active admin structural screen orchestration object.
 * @return void
 */
function swm7_register_core_help_tabs( $screen ) {
	if ( ! $screen instanceof \WP_Screen ) {
		return;
	}

	// Tab 1: General Overview.
	$screen->add_help_tab(
		array(
			'id'      => 'swm7_core_overview',
			'title'   => 'Dashboard Guide',
			'content' => '<h3>Website administration and control of user visits.</h3>
				<p>Features include:</p>
				<ul>
					<li>Advanced control of site visits and user actions.</li>
					<li>Real-time WAF protection against exploits, flood, brute-force attacks, and Geo-Spoofing / VPN masking.</li>
					<li>File editor for key system files (<code>index.php, robots.txt, .htaccess, wp-config.php</code>).</li>
					<li>Comprehensive management of WordPress wp-cron tasks.</li>
					<li>Geolocation and detailed traffic statistics.</li>
				</ul>',
		)
	);

	// Tab 2: Chapter 1.
	$screen->add_help_tab(
		array(
			'id'      => 'swm7_core_ch1',
			'title'   => 'Chapter 1: Top Bar Filters',
			'content' => '<h3>First-Level Filtration (Top Bar)</h3>
				<p>The top toolbar allows you to slice log traffic using sharp granular sorting vectors before diving into deeply specific records:</p>
				<ul>
					<li><strong>Filter by Role:</strong> Isolate specific user groups (e.g., Guests, Subscribers, Administrators) to analyze their behavioral traffic.</li>
					<li><strong>Filter by Time:</strong> Navigate through historical traffic logs neatly grouped by years and months.</li>
					<li><strong>Filter by Country:</strong> Instantly isolate or check traffic origin using two-letter international country codes (e.g., BY, US, RU).</li>
					<li><strong>Live Search:</strong> Dynamically filter logs by a specific Username or target IP address instantly.</li>
				</ul>',
		)
	);

	// Tab 3: Chapter 2.
	$screen->add_help_tab(
		array(
			'id'      => 'swm7_core_ch2',
			'title'   => 'Chapter 2: Status Tabs',
			'content' => '<h3>Status Tabs (Second-Level Filtration)</h3>
				<p>The navigation tabs directly above the main grid allow you to quickly filter connections by their strict security system evaluation state:</p>
				<ul>
					<li><strong>All Visits:</strong> General ledger tracking absolutely all connections.</li>
					<li><strong>Unlogged:</strong> Guest hits and non-authenticated public traffic streams.</li>
					<li><strong>Success:</strong> Authorized entries into your active WordPress workspace.</li>
					<li><strong>Failed:</strong> Dropped authorization attempts. High values here signify ongoing Brute-Force attacks.</li>
					<li><strong>Robots:</strong> Validated search indexers, crawlers, and scrapers.</li>
					<li><strong>Black list:</strong> Entities that are currently actively suspended by the firewall.</li>
				</ul>',
		)
	);

	// Tab 4: Chapter 3.
	$screen->add_help_tab(
		array(
			'id'      => 'swm7_core_ch3',
			'title'   => 'Chapter 3: Live Streams',
			'content' => '<h3>Live Monitoring & Synchronization</h3>
				<p>Toggle the <strong>SSE Switch</strong> (at the top of the page – centered animated icon) to open an active, lightweight background connection stream. When enabled, your dashboard metrics and side panel meta-boxes will update dynamically on the fly without refreshing the page. This is critical for catching malicious scanners in the act.</p>',
		)
	);

	// Tab 5: Chapter 4.
	$screen->add_help_tab(
		array(
			'id'      => 'swm7_core_ch4',
			'title'   => 'Chapter 4: Toolkit',
			'content' => '<h3>System Maintenance Toolkit</h3>
			<ul>
				<li><strong>index.php Editor:</strong> Securely manages the core WordPress entry script to block backdoors and prevent malicious code injections.</li>

				<li><strong>robots.txt Editor:</strong> Instantly configures crawler directives to control how search engine bots index your public resources.</li>

				<li><strong>.htaccess Editor:</strong> Manages server-level Apache rules, URL rewrites, and active network security bans in real time.</li>

				<li><strong>wp-config.php Editor:</strong> Grants safe access to core installation constants, database credentials, and global runtime parameters.</li>

				<li><strong>wp-cron Tasks Manager:</strong> Monitors scheduled automated background tasks to easily detect orphan hooks and event conflicts.</li>

				<li><strong>Statistics Viewer:</strong> Renders localized visit reports in tables or graphs, cross-referenced by country codes and months.</li>

				<li><strong>WordPress Console:</strong> Provides a safe sandboxed shell session for PHP execution, requiring strict secret key validation.</li>

				<li><strong>debug.log Viewer:</strong> Displays the native WordPress error stream directly in the dashboard to quickly track and clear PHP bugs.</li>
			</ul>',
		)
	);

	// Tab 6: Chapter 5.
	$screen->add_help_tab(
		array(
			'id'      => 'swm7_core_ch5',
			'title'   => 'Chapter 5: Bulk actions',
			'content' => '<h3>Bulk actions List</h3>
			<ul>
				<li><strong>Clear:</strong> Clears the <code>black_list</code> field of the selected DB records.</li>

				<li><strong>Delete:</strong> Deletes visit records (for which the <code>black_list</code> field is empty into DB).</li>

				<li><strong>Report:</strong> Generates a printable report on website visits.</li>
			</ul>',
		)
	);

	// Tab 7: Chapter 6.
	$screen->add_help_tab(
		array(
			'id'      => 'swm7_core_ch6',
			'title'   => 'Chapter 6: Attack Types',
			'content' => '<h3>WAF Security Rules & Attack Classifications</h3>
				<p>The integrated Web Application Firewall (WAF) analyzes incoming payloads and volumetric request velocity maps. Below is the precise signature matrix used to intercept and flag threats:</p>
				<table class="widefat fixed striped" style="margin-top:10px; border:1px solid #ccd0d4;">
					<thead>
						<tr>
							<th style="width:25%; font-weight:bold;">Attack Type (Group)</th>
							<th style="width:45%; font-weight:bold;">Target Vectors & Checked Signatures</th>
							<th style="width:30%; font-weight:bold;">Core Display Label</th>
						</tr>
					</thead>
					<tbody>
						<tr>
							<td><strong>Core Protection</strong></td>
							<td>Protects critical assets: <code>wp-config</code>, <code>etc/passwd</code>, <code>.env</code>, <code>.git/config</code>, <code>dump.sql</code>, Directory Traversal paths (<code>../</code>), PHP stream wrappers, and unapproved PHP executions in <code>uploads</code> or <code>cache</code> folders.</td>
							<td><code>Core System Protection & Anti-Shell Layer</code></td>
						</tr>
						<tr>
							<td><strong>Anti-Enumeration</strong></td>
							<td>Intercepts aggressive automated user scraping sequences via WordPress REST API endpoints (<code>wp-json/wp/v2/users</code>) and author URL scanning parameters.</td>
							<td><code>Scan & Username Enumeration Protection</code></td>
						</tr>
						<tr>
							<td><strong>Code Injection</strong></td>
							<td>Mitigates Remote Code Execution (RCE), XSS, and SQL Injection footprints, scanning for blocks like <code>eval()</code>, <code>base64_decode()</code>, <code>UNION SELECT</code>, or <code>&lt;script&gt;</code>.</td>
							<td><code>SQL & Code Injection Protection</code></td>
						</tr>
						<tr>
							<td><strong>Bad Bots</strong></td>
							<td>Blocks malicious vulnerability mapping tools, vulnerability indexers, and automated command line frameworks matching specific User-Agent signatures.</td>
							<td><code>Malicious Scanner Request</code></td>
						</tr>
						<tr>
							<td><strong>Bot Verification (FCrDNS &amp; Web Bot Auth)</strong></td>
							<td>Validates legitimate search engines via Forward-Confirmed Reverse DNS (FCrDNS) and verifies modern AI/search crawlers cryptographically via <strong>RFC 9421 Web Bot Auth (Ed25519)</strong> public key directories, blocking forged crawler identities.</td>
							<td><code>Fake Search Engine Bot (Spoofed User-Agent)</code> / <code>Invalid Web Bot Auth Signature (RFC 9421)</code></td>
						</tr>
						<tr>
							<td><strong>HTTP Header Anomaly</strong></td>
							<td>Detects headless scrapers and spoofed browser User-Agents missing mandatory <code>Accept-Language</code> headers or using raw wildcard <code>*/*</code> profiles, while exempting verified crawlers and same-origin AJAX/Fetch subrequests.</td>
							<td><code>HTTP Header Anomaly Protection</code></td>
						</tr>
						<tr>
							<td><strong>Flood / Rate Limit</strong></td>
							<td>Enforces a 60-second sliding-window page view limit for guest visitors (default: <code>20 req/min</code>) and a <code>30 req/min</code> cap for soft-verified bots (grouped by <code>/64</code> on IPv6), while exempting logged-in users and verified search engines.</td>
							<td><code>Flood / Rapid Request Rate Limit</code></td>
						</tr>
						<tr>
							<td><strong>Brute-Force Limit</strong></td>
							<td>Tracks single-source failed authentication velocity (default: <code>5 attempts / 2 sec</code>) and monitors distributed botnet credential stuffing (<code>5+ unique IPs</code> failing within 10 minutes), dynamically triggering a global 1-hour anti-bot CAPTCHA lock.</td>
							<td><code>Brute-Force &amp; Botnet Pool Defense</code></td>
						</tr>
						<tr>
							<td><strong>Geo-Spoofing / VPN</strong></td>
							<td>Calculates the great-circle distance (Haversine formula) between provider GeoIP coordinates and hardware browser GPS data, flagging anomalies when spatial deviation exceeds <code>150 km</code>.</td>
							<td><code>Geo-Spoofing / VPN detected</code></td>
						</tr>
					</tbody>
				</table>',
		)
	);

	// Tab 8: Conclusion.
	$screen->add_help_tab(
		array(
			'id'      => 'swm7_core_conclusion',
			'title'   => 'Conclusion',
			'content' => '<h3>System Security Notes</h3>
				<p>Regularly check the <strong>Failed</strong> tab to spot brute-force attempts early. Keep an eye on your <strong>Blacklist</strong> metrics to ensure the automated firewall blocks malicious traffic cleanly. Stay secure, monitor wise, and have a smooth site administration experience!</p>',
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
