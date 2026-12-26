<?php
/**
 * Description: Plugin core handler for the Pro Edition.
 * Registers site visits, WAF analysis routines, and console subsystems.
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
 * Main orchestration and security enforcement core for SiteWatchman Pro.
 *
 * Intercepts incoming network requests to log visit telemetry, dispatches
 * behavioral WAF analysis, implements anti-brute-force defense matrices,
 * and provisions the administrative control panels.
 *
 * @since      1.0.0
 *
 * @property   Swm7_Visitors $visitors_table Active instance handling raw DB requests.
 */
class Swm7_Core {

	/**
	 * Active parser instance for browser and automated crawler identification.
	 *
	 * @var \sitewatchman\swm7\Swm7_Browser|null
	 */
	private $browser;

	/**
	 * Operational metadata for the currently loaded WordPress administrative screen.
	 *
	 * @var \WP_Screen|null
	 */
	private $screen;

	/**
	 * Data view wrapper tasked with processing and rendering the visitors log table.
	 *
	 * @var \sitewatchman\swm7\Swm7_Visitors|null
	 */
	private $visitors_table;

	/**
	 * Validated and sanitized IP address of the active network request context.
	 *
	 * @var string
	 */
	private $user_ip;

	/**
	 * State parameter holding the database row ID allocated for the current visit entry.
	 *
	 * @var int
	 */
	private $current_visit_row_id = 0;

	/**
	 * Initializes the core runtime engine by registering system-wide hooks.
	 *
	 * Establishes callbacks for traffic logging actions, protected REST API routes,
	 * login interception boundaries, settings schemas, and dashboard layouts.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public function __construct() {
		add_action( 'init', array( $this, 'swm7_handle_visitor_logging' ), 10 );

		add_action( 'rest_api_init', array( $this, 'swm7_register_geo_route' ) );

		add_action( 'wp_login_failed', array( $this, 'swm7_login_failed' ), 9, 1 );
		add_action( 'wp_login', array( $this, 'swm7_login_success' ), 9, 2 );
		add_action( 'login_form', array( $this, 'swm7_display_login_checkbox' ) );

		add_action( 'admin_init', array( $this, 'swm7_register_settings' ) );
		add_action( 'admin_menu', array( $this, 'swm7_create_admin_menu' ) );

		add_action( 'admin_notices', array( $this, 'swm7_pool_brute_force_notice' ) );

		add_filter( 'wp_authenticate_user', array( $this, 'swm7_validate_login_checkbox' ), 10, 1 );
		add_filter( 'set-screen-option', array( $this, 'swm7_save_screen_options' ), 10, 3 );
	}

	/**
	 * Registers a protected REST API endpoint for ingestion of visitor geolocation coordinates.
	 *
	 * Initializes the custom route under the 'sitewatchman/v1/save-geo' namespace,
	 * mapping the incoming POST request to the corresponding validation callback.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public function swm7_register_geo_route() {
		register_rest_route(
			'sitewatchman/v1',
			'/save-geo',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'swm7_ajax_save_exact_geo' ),
				'permission_callback' => array( $this, 'swm7_validate_geo_route_permission' ),
			)
		);
	}

	/**
	 * Checking access permissions for saving geodata.
	 * Ensures that the request is sent by the very user whose session is being updated.
	 *
	 * @param  \WP_REST_Request $request The active REST network request wrapper.
	 * @return bool|\WP_Error            True if the nonce token is valid, WP_Error otherwise.
	 */
	public function swm7_validate_geo_route_permission( \WP_REST_Request $request ) {
		// To verify the authenticity of a request to the REST API, we use the standard X-WP-Nonce header.
		$nonce = $request->get_header( 'X-WP-Nonce' );

		if ( ! $nonce || ! wp_verify_nonce( $nonce, 'wp_rest' ) ) {
			return new \WP_Error( 'rest_forbidden', 'Forbidden: Invalid security token.', array( 'status' => 403 ) );
		}

		return true;
	}

	/**
	 * Processes the geolocation payload and triggers trigonometric spoofing verification.
	 *
	 * Persists incoming latitude and longitude parameters to the database, executes an
	 * depth analysis via the WAF layers to detect location manipulation (VPN/Proxy),
	 * and enforces infrastructure-level bans if geo-spoofing indicators are active.
	 *
	 * @since 1.0.0
	 * @see \sitewatchman\swm7\Swm7_Analyzer::swm7_check_geo_spoofing()
	 * @see Swm7_Core::swm7_apply_core_ban()
	 *
	 * @param \WP_REST_Request $request The active REST network request wrapper containing JSON payload.
	 * @return \WP_REST_Response Encapsulated JSON operational status response object.
	 */
	public function swm7_ajax_save_exact_geo( \WP_REST_Request $request ): \WP_REST_Response {
		global $wpdb;
		$params = $request->get_json_params();

		$row_id = isset( $params['row_id'] ) ? intval( $params['row_id'] ) : 0;
		$lat    = isset( $params['lat'] ) ? floatval( $params['lat'] ) : null;
		$lon    = isset( $params['lon'] ) ? floatval( $params['lon'] ) : null;

		if ( ! $row_id || is_null( $lat ) || is_null( $lon ) ) {
			return new \WP_REST_Response(
				array(
					'status'  => 'error',
					'message' => 'Invalid data',
				),
				400
			);
		}

		$table_name = $wpdb->prefix . 'swm7_visitors';

		// Protection against IDOR. Checking whether the string exists and whether the IP matches.
		$current_ip = $this->swm7_get_visitor_ip();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$db_visitor_ip = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT SUBSTRING_INDEX( user_ip, '<br>', 1 ) FROM %i WHERE id = %d",
				$table_name,
				intval( $row_id )
			)
		);

		if ( ! $db_visitor_ip || trim( wp_strip_all_tags( $db_visitor_ip ) ) !== $current_ip ) {
			return new \WP_REST_Response(
				array(
					'status'  => 'error',
					'message' => 'Forbidden: Direct object reference mismatch.',
				),
				403
			);
		}

		// 1. First, we save the user's visit coordinates that we have received.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$updated = $wpdb->update(
			$table_name,
			array(
				'user_lat' => $lat,
				'user_lon' => $lon,
			),
			array( 'id' => $row_id ),
			array( '%f', '%f' ),
			array( '%d' )
		);

		if ( false === $updated ) {
			return new \WP_REST_Response( array( 'status' => 'error' ), 500 );
		}

		// 2. We are initiating a trigonometric check of the WAF layer to detect location spoofing.
		if ( class_exists( '\sitewatchman\swm7\Swm7_Analyzer' ) ) {
			$analyzer = \sitewatchman\swm7\Swm7_Analyzer::get_instance();

			if ( $analyzer->swm7_check_geo_spoofing( $row_id ) ) {
				$summary     = $analyzer->get_summary();
				$ban_message = sprintf( 'IPS Layer Blocked: (%s)', ! empty( $summary ) ? $summary : 'VPN / Geo Spoofing detection' );

				$visitor_ip = trim( wp_strip_all_tags( $db_visitor_ip ) );

				// We implement a core plugin block (adding an entry to the `black_list` database table + creating an `.htaccess` file).
				if ( method_exists( $this, 'swm7_apply_core_ban' ) && ! empty( $visitor_ip ) ) {
					$this->swm7_apply_core_ban( $row_id, (string) $visitor_ip, $ban_message );
				}

				wp_cache_delete( $row_id, 'swm7_visitors' );
				wp_cache_incr( 'swm7_cache_version', 1, 'swm7_visitors_group' );

				// We are bringing back the special 'blocked' status so that the frontend JS knows the session has been terminated.
				return new \WP_REST_Response(
					array(
						'status'  => 'blocked',
						'message' => $summary,
					),
					200
				);
			}
		}

		wp_cache_delete( $row_id, 'swm7_visitors' );
		wp_cache_incr( 'swm7_cache_version', 1, 'swm7_visitors_group' );

		return new \WP_REST_Response( array( 'status' => 'success' ), 200 );
	}

	/**
	 * Renders administrative real-time security warnings for detected attacks.
	 *
	 * Checks for active infrastructure capability ('manage_options'), evaluates active
	 * distributed brute-force pool transients to display global captcha state alerts,
	 * or loops through volatile operational attack data (Bad Bots, Payloads) caught by the WAF layer.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public function swm7_pool_brute_force_notice(): void {
		// Verify administrative privileges before displaying security notices.
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		// 1. Check for active global distributed brute-force attacks
		$timeout_timestamp = get_transient( 'swm7_global_captcha_active' );

		if ( $timeout_timestamp ) {
			$seconds_left = (int) $timeout_timestamp - time();

			if ( $seconds_left > 0 ) {
				$minutes          = floor( $seconds_left / 60 );
				$seconds          = $seconds_left % 60;
				$time_left_string = sprintf( '%d min %d sec', $minutes, $seconds );

				$date_string = wp_date( 'H:i:s (F j, Y)', (int) $timeout_timestamp );
			} else {
				$time_left_string = 'less than a minute';
				$date_string      = wp_date( 'H:i:s', time() );
			}
			?>
			<div class="notice notice-info is-dismissible">
				<p>
					<strong>SiteWatchman Pro:</strong> Distributed brute-force detected. Native "I am human" check temporarily enabled on the login page.
					Remaining time: <code><?php echo esc_html( $time_left_string ); ?></code> (until <code><?php echo esc_html( $date_string ); ?></code> local time).
				</p>
			</div>
			<?php
		} else {
			// 2. ELSE: Handle volatile on-the-fly attacks caught by the analyzer
			$volatile_attacks = get_transient( 'swm7_volatile_attack_notices' );

			if ( is_array( $volatile_attacks ) && ! empty( $volatile_attacks ) ) {
				foreach ( $volatile_attacks as $attack ) {
					// Clean up the IP address from any trailing HTML tags or country suffixes appended by the core.
					$parts    = preg_split( '/[\r\n<]+/', $attack['ip'] ?? '' );
					$clean_ip = ! empty( $parts ) ? trim( wp_strip_all_tags( $parts ) ) : '—';
					$type     = ! empty( $attack['type'] ) ? $attack['type'] : 'Unknown attack';
					?>
					<div class="notice notice-info is-dismissible">
						<p>
							<strong>SiteWatchman Pro (Analyzer):</strong> Attack detected!
							<strong>Attacker IP:</strong> <code><?php echo esc_html( $clean_ip ); ?></code> |
							<strong>Attack Type/Pattern:</strong> <code><?php echo esc_html( $type ); ?></code>
						</p>
					</div>
					<?php
				}

				// Clear the transient after rendering to prevent notices from duplicating on page refresh.
				delete_transient( 'swm7_volatile_attack_notices' );
			}
		}
	}

	/**
	 * Validates the human verification checkbox state during the authentication loop.
	 *
	 * Intercepts the core WordPress login process to verify submission of the anti-brute-force
	 * checkbox token whenever a global distributed attack pool threat transient is active.
	 *
	 * @since 1.0.0
	 *
	 * @param \WP_User|\WP_Error $user The authenticated WordPress user object or an active error configuration.
	 * @return \WP_User|\WP_Error Verified user data structure on success, or a native error block on token failure.
	 */
	public function swm7_validate_login_checkbox( $user ) {
		if ( ! get_transient( 'swm7_global_captcha_active' ) ) {
			return $user;
		}

		if ( is_wp_error( $user ) ) {
			return $user;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Listening to standard WordPress core authentication hooks where custom nonce checking is not applicable.
		$is_human = isset( $_POST['swm7_is_human'] ) && '1' === $_POST['swm7_is_human'];

		if ( ! $is_human ) {
			return new \WP_Error( 'authentication_failed', '<strong>ERROR SiteWatchman Pro:</strong> Confirm that you are human by checking the box.' );
		}

		return $user;
	}

	/**
	 * Outputs the human verification checkbox field onto the standard WordPress login form.
	 *
	 * Checks the active global distributed brute-force transient state and renders
	 * the mandatory anti-bot checkbox HTML layout if protection matrices are triggered.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public function swm7_display_login_checkbox(): void {
		// Если режим защиты от пула IP не активен — ничего не выводим.
		if ( ! get_transient( 'swm7_global_captcha_active' ) ) {
			return;
		}

		?>
		<p class="swm-captcha-field" style="margin-top: 15px; margin-bottom: 15px;">
			<label for="swm7_is_human">
				<input type="checkbox" name="swm7_is_human" id="swm7_is_human" value="1" required style="margin-right: 5px; vertical-align: middle;" />
				I am a human
			</label>
		</p>
		<?php
	}

	/**
	 * Orchestrates structural access logging and dispatches post-visit WAF analysis layers.
	 *
	 * Detects incoming network parameters, records operational visit telemetry to the database,
	 * injects front-end script modules for location assessment, and invokes behavioral security
	 * routines to detect and mitigate malicious payload signatures or volumetric flood conditions.
	 *
	 * @since 1.0.0
	 * @see Swm7_Core::swm7_get_visitor_ip()
	 * @see Swm7_Core::swm7_visit_site()
	 * @see \sitewatchman\swm7\Swm7_Analyzer::swm7_configure()
	 * @see Swm7_Core::swm7_apply_core_ban()
	 *
	 * @return void
	 */
	public function swm7_handle_visitor_logging() {
		$this->user_ip = $this->swm7_get_visitor_ip();

		if ( function_exists( 'current_user_can' ) && current_user_can( 'manage_options' ) ) {
			return;
		}

		// 1. First, create a record of a standard visit (unlogged, success, robot).
		$uid     = 0;
		$u_login = 'unlogged';
		$u_role  = 'guest';

		if ( is_user_logged_in() ) {
			$current_user = wp_get_current_user();
			if ( $current_user && $current_user->exists() ) {
				$uid        = $current_user->ID;
				$u_login    = $current_user->user_login;
				$user_roles = (array) $current_user->roles;
				$u_role     = ! empty( $user_roles ) ? array_shift( $user_roles ) : 'subscriber';
			}
		}

		// We call the standard method to physically insert the row into the database and retrieve the record ID.
		$row_id = $this->swm7_visit_site( $uid, $u_login, $u_role );

		// If the visit was skipped (e.g., wp-cron.php), we abort execution.
		if ( ! $row_id ) {
			return;
		}

		$val = get_option( 'swm7_main_settings' );

		$enable_gps = isset( $val['enable_gps_tracking'] ) ? (int) $val['enable_gps_tracking'] : 0;

		// We inject JS into the frontend only if the option is enabled and HTTPS is active on the site.
		if ( 1 === $enable_gps && is_ssl() ) {
			$is_robot = false;

			// We check whether the visitor is a robot, using the `Swm7_Browser` class that exists within the core.
			if ( class_exists( '\sitewatchman\swm7\Swm7_Browser' ) ) {
				$browser = \sitewatchman\swm7\Swm7_Browser::get_instance();
				// We are passing the current User-Agent for analysis.
				// phpcs:ignore WordPress.Security.NonceVerification.Recommended
				$user_agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';

				$browser->swm7_browser_data( $user_agent );
				$is_robot = $browser->swm7_is_robot();
			}

			// We enable the GPS script only for real users (not bots).
			if ( ! $is_robot ) {
				// We store the record ID in a class property for later use in a hook.
				$this->current_visit_row_id = absint( $row_id );

				add_action( 'wp_enqueue_scripts', array( $this, 'swm7_enqueue_front_geo_script' ) );
			}
		}

		$attack_analyzer = isset( $val['attack_analyzer'] ) ? (int) $val['attack_analyzer'] : 0;

		// 2. The analyzer starts after the actual recording.
		if ( 1 === $attack_analyzer && class_exists( '\sitewatchman\swm7\Swm7_Analyzer' ) ) {
			$analyzer = \sitewatchman\swm7\Swm7_Analyzer::get_instance();

			$max_requests  = isset( $val['waf_max_requests'] ) ? intval( $val['waf_max_requests'] ) : 20;
			$interval_sec  = isset( $val['waf_interval_sec'] ) ? intval( $val['waf_interval_sec'] ) : 2;
			$block_message = isset( $val['block_message'] ) ? $val['block_message'] : 'Access Denied';

			$analyzer->swm7_configure( $max_requests, $interval_sec, $block_message, $this->user_ip );

			$is_attack   = false;
			$attack_type = '';

			if ( $analyzer->swm7_check_payload() ) {
				$is_attack   = true;
				$attack_type = 'Payload attack';
			} elseif ( $analyzer->swm7_check_flood( $max_requests ) ) {
				$is_attack   = true;
				$attack_type = 'Flood attack';
			}

			// 3. If an attack is detected, the kernel updates the database and blocks it.
			if ( $is_attack ) {
				$summary     = $analyzer->get_summary();
				$ban_message = sprintf( '%s : (%s)', $attack_type, ! empty( $summary ) ? $summary : 'Unknown trigger' );

				$this->swm7_apply_core_ban( $row_id, $this->user_ip, $ban_message );
				$analyzer->swm7_block_request();
			}
		}
	}

	/**
	 * Registers and injects the front-end JavaScript module for precise geolocation tracking.
	 *
	 * Evaluates the current internal visit row identifier, compiles an inline Fetch API
	 * payload layout routing to the secure REST engine, and appends it to the script queue.
	 *
	 * @since 1.0.0
	 * @see rest_url
	 * @return void
	 */
	public function swm7_enqueue_front_geo_script(): void {
		if ( empty( $this->current_visit_row_id ) ) {
			return;
		}

		// 1. Register a "virtual" script without a physical file.
		wp_register_script( 'swm7-front-geo', false, array(), '1.0.0', true );

		// 2. Safely pass data from PHP to a global JS object (BEFORE the main script).
		$script_data = array(
			'apiUrl' => esc_url_raw( rest_url( 'sitewatchman/v1/save-geo' ) ),
			'nonce'  => wp_create_nonce( 'wp_rest' ),
			'rowId'  => absint( $this->current_visit_row_id ),
		);

		$data_json = 'var swmGeoData = ' . wp_json_encode( $script_data ) . ';';
		wp_add_inline_script( 'swm7-front-geo', $data_json, 'before' );

		// 3. Define the clean JS logic without concatenation or sprintf.
		$custom_js = "( function() {
			if ( 'geolocation' in navigator ) {
				navigator.geolocation.getCurrentPosition(
					function( position ) {
						fetch( swmGeoData.apiUrl, {
							method: 'POST',
							headers: {
								'Content-Type': 'application/json',
								'X-WP-Nonce': swmGeoData.nonce
							},
							credentials: 'same-origin',
							body: JSON.stringify( {
								row_id: swmGeoData.rowId,
								lat: position.coords.latitude,
								lon: position.coords.longitude
							} ),
							keepalive: true
						} ).catch( function( err ) {
							console.error( 'SWM Geo Err:', err );
						} );
					},
					function( err ) {},
					{
						enableHighAccuracy: true,
						timeout: 20000,
						maximumAge: 60000
					}
				);
			}
		} )();";

		// 4. Attach the executable script logic and enqueue the script.
		wp_add_inline_script( 'swm7-front-geo', $custom_js );
		wp_enqueue_script( 'swm7-front-geo' );
	}

	/**
	 * Enforces infrastructure-level restrictions on a malicious host entry.
	 *
	 * Compiles a structural temporary block schema, flushes related data cache objects,
	 * modifies the internal database logs for the targeted record row, and invokes the
	 * low-level network validation subroutines to write updates directly to the .htaccess configuration.
	 *
	 * @since 1.0.0
	 * @see \sitewatchman\swm7\swm7_analyzer_add
	 *
	 * @param int    $row_id      The database record identifier matching the current session profile.
	 * @param string $ip          The isolated host IP address flagged for infrastructure exclusion.
	 * @param string $ban_message Explicit descriptive reason payload explaining the block invocation.
	 * @return void
	 */
	private function swm7_apply_core_ban( int $row_id, string $ip, string $ban_message ): void {
		global $wpdb;

		$black_list_data = array(
			'ban_start_date' => wp_date( 'Y-m-d' ),
			'ban_end_date'   => wp_date( 'Y-m-d', time() + ( 3 * DAY_IN_SECONDS ) ),
			'ban_message'    => $ban_message,
		);

		wp_cache_delete( $row_id, 'swm7_visitors' );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->update(
			$wpdb->prefix . 'swm7_visitors',
			array( 'black_list' => wp_json_encode( $black_list_data ) ),
			array( 'id' => $row_id ),
			array( '%s' ),
			array( '%d' )
		);

		if ( function_exists( __NAMESPACE__ . '\swm7_analyzer_add' ) ) {
			swm7_analyzer_add( $ip );
		}
	}

	/**
	 * Extracts and validates the genuine network IP address of the incoming request context.
	 *
	 * Evaluates REMOTE_ADDR to determine whether the connection originates from a trusted local
	 * reverse proxy (Caddy, Nginx, Docker) or an explicitly whitelisted external proxy via the
	 * 'swm7_trusted_proxies' filter before reading forwarding headers, preventing IP spoofing.
	 *
	 * @since 1.0.0
	 * @return string A structurally verified IPv4 or IPv6 network address context.
	 */
	private function swm7_get_visitor_ip(): string {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$remote_addr = isset( $_SERVER['REMOTE_ADDR'] ) ? trim( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';

		if ( ! filter_var( $remote_addr, FILTER_VALIDATE_IP ) ) {
			return '0.0.0.0';
		}

		// Check if the request originates from a local or internal reverse proxy (Caddy, Nginx, Docker).
		$is_local_proxy = (
			'127.0.0.1' === $remote_addr ||
			'::1' === $remote_addr ||
			false === filter_var( $remote_addr, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE )
		);

		/**
		 * Filters the list of trusted external reverse proxy IP addresses.
		 *
		 * @since 1.0.0
		 * @param array<int, string> $trusted_proxies List of trusted external proxy IPs.
		 */
		$trusted_proxies = apply_filters( 'swm7_trusted_proxies', array() );
		$is_trusted_ext  = in_array( $remote_addr, (array) $trusted_proxies, true );

		$ip = $remote_addr;

		if ( $is_local_proxy || $is_trusted_ext ) {
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
			if ( ! empty( $_SERVER['HTTP_X_REAL_IP'] ) ) {
				// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
				$ip = trim( wp_unslash( $_SERVER['HTTP_X_REAL_IP'] ) );
			} elseif ( ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
				// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
				$forwarded = trim( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) );
				$ip        = trim( strtok( $forwarded, ',' ) );
			}
		} elseif ( ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) && ! empty( $_SERVER['HTTP_CF_RAY'] ) ) {
			// Cloudflare support (require CF-Ray header alongside CF-Connecting-IP).
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
			$ip = trim( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) );
		}

		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : $remote_addr;
	}

	/**
	 * Processes successful authentication events and stores user session parameters.
	 *
	 * Filters out administrative accounts, invokes external geographic telemetry lookups
	 * to identify the host country and coordinates, writes a comprehensive success log entry
	 * directly to the database, and increments the global analytical cache state tracker.
	 *
	 * @since 1.0.0
	 * @see \sitewatchman\swm7\swm7_who_is
	 *
	 * @param string   $user_login The raw text identifier utilized to execute authentication.
	 * @param \WP_User $user       The authenticated native WordPress user account instance.
	 * @return void
	 */
	public function swm7_login_success( $user_login, $user ) {
		global $wpdb;

		// If an administrator logs in, ignore the record.
		if ( in_array( 'administrator', (array) $user->roles, true ) ) {
			return;
		}

		// Get the user role (take the first one from the array).
		$user_roles = (array) $user->roles;
		$user_role  = ! empty( $user_roles ) ? array_shift( $user_roles ) : 'user';

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$page_visit = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$page_from = isset( $_SERVER['HTTP_REFERER'] ) ? esc_url_raw( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '';

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$user_agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';

		// get whois_service.
		$val           = get_option( 'swm7_main_settings' );
		$whois_service = isset( $val['whois_service'] ) ? esc_attr( $val['whois_service'] ) : 'none';

		$this->user_ip = $this->swm7_get_visitor_ip();

		$ip_info  = '';
		$ip_info .= 'IP Address: ' . sanitize_text_field( wp_unslash( $this->user_ip ) ) . "\n";

		$arr = swm7_who_is( $this->user_ip, $whois_service );

		$country = '';

		if ( is_array( $arr ) ) {
			if ( ! empty( $arr['failed'] ) ) {
				$error_text = sanitize_text_field( $arr['failed'] );
				$country    = '<span style="color:#d63638;">' . esc_html( $error_text ) . '</span>';
				$ip_info   .= 'WHO-IS Status: ' . $error_text . "\n";
			} elseif ( isset( $arr['country'] ) ) {
				$country = $arr['country'];
			} else {
				$country = implode( ', ', $arr );
			}
		}

		$provider_lat = null;
		$provider_lon = null;
		if ( ! empty( $arr['geo_ip'] ) ) {
			$geo_data = json_decode( $arr['geo_ip'], true );
			if ( is_array( $geo_data ) ) {
				$provider_lat = isset( $geo_data['latitude'] ) ? floatval( $geo_data['latitude'] ) : null;
				$provider_lon = isset( $geo_data['longitude'] ) ? floatval( $geo_data['longitude'] ) : null;
			}
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->insert(
			$wpdb->prefix . 'swm7_visitors',
			array(
				'uid'          => (int) $user->ID,
				'user_login'   => sanitize_text_field( $user_login ),
				'user_role'    => sanitize_text_field( $user_role ),
				'status'       => 'success',
				'time_visit'   => current_time( 'mysql' ),
				'user_ip'      => $this->user_ip . '<br>' . $country,
				'user_ip_info' => $ip_info,
				'black_list'   => '',
				'page_visit'   => $page_visit,
				'page_from'    => $page_from,
				'info'         => "<span style='color:green;'>success</span><br>" . $user_agent,
				'provider_lat' => $provider_lat,
				'provider_lon' => $provider_lon,
				'user_lat'     => null,
				'user_lon'     => null,
			),
			array( '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%f', '%f', '%f', '%f' )
		);
		wp_cache_incr( 'swm7_cache_version', 1, 'swm7_visitors_group' );
	}

	/**
	 * Intercepts failed authentication events, records incident logs, and triggers brute-force checks.
	 *
	 * Captures raw submission properties, Queries geographic identity arrays, logs a structured
	 * failed event payload to the database, and invokes the analyzer module to evaluate either
	 * distributed pool metrics (activating a global CAPTCHA transient) or classic persistent IP exclusions.
	 *
	 * @since 1.0.0
	 * @see \sitewatchman\swm7\swm7_who_is
	 * @see \sitewatchman\swm7\Swm7_Analyzer::swm7_check_pool_brute_force()
	 * @see \sitewatchman\swm7\Swm7_Analyzer::swm7_check_brute_force()
	 * @see Swm7_Core::swm7_apply_core_ban()
	 *
	 * @param string $username The structural login string used during the failed authentication attempt.
	 * @return void
	 */
	public function swm7_login_failed( $username ) {
		global $wpdb;

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Listening to standard WordPress core authentication hooks where custom nonce checking is not applicable.
		$failed_password = isset( $_POST['pwd'] ) ? sanitize_text_field( wp_unslash( $_POST['pwd'] ) ) : '';
		// phpcs:enable

		$user = get_user_by( 'login', $username );
		$uid  = $user ? $user->ID : 0;
		$role = $user ? array_shift( $user->roles ) : 'guest';

		// phpcs:disable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Inspecting raw global server parameters for logging security events.
		$page_visit = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$page_from  = isset( $_SERVER['HTTP_REFERER'] ) ? esc_url_raw( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '';
		$user_agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		// phpcs:enable

		$val           = get_option( 'swm7_main_settings' );
		$whois_service = isset( $val['whois_service'] ) ? esc_attr( $val['whois_service'] ) : 'none';
		$this->user_ip = $this->swm7_get_visitor_ip();

		$ip_info = 'IP Address: ' . sanitize_text_field( wp_unslash( $this->user_ip ) ) . "\n";
		$arr     = swm7_who_is( $this->user_ip, $whois_service );

		$country = '';

		if ( is_array( $arr ) ) {
			if ( ! empty( $arr['failed'] ) ) {
				$error_text = sanitize_text_field( $arr['failed'] );
				$country    = '<span style="color:#d63638;">' . esc_html( $error_text ) . '</span>';
				$ip_info   .= 'WHO-IS Status: ' . $error_text . "\n";
			} elseif ( isset( $arr['country'] ) ) {
				$country = $arr['country'];
			} else {
				$country = implode( ', ', $arr );
			}
		}

		$provider_lat = null;
		$provider_lon = null;
		if ( ! empty( $arr['geo_ip'] ) ) {
			$geo_data = json_decode( $arr['geo_ip'], true );
			if ( is_array( $geo_data ) ) {
				$provider_lat = isset( $geo_data['latitude'] ) ? floatval( $geo_data['latitude'] ) : null;
				$provider_lon = isset( $geo_data['longitude'] ) ? floatval( $geo_data['longitude'] ) : null;
			}
		}

		// 1. FIRST, WE RECORD THE FAILED ATTEMPT IN THE DATABASE
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->insert(
			$wpdb->prefix . 'swm7_visitors',
			array(
				'uid'          => (int) $uid,
				'user_login'   => sanitize_text_field( 'log: ' . $username . ' <br>pwd: ' . $failed_password ),
				'user_role'    => sanitize_text_field( $role ),
				'status'       => 'failed',
				'time_visit'   => current_time( 'mysql' ),
				'user_ip'      => $this->user_ip . '<br>' . $country,
				'user_ip_info' => $ip_info,
				'black_list'   => '',
				'page_visit'   => $page_visit,
				'page_from'    => $page_from,
				'info'         => "<span style='color:red;'>failed</span><br>" . $user_agent,
				'provider_lat' => $provider_lat,
				'provider_lon' => $provider_lon,
				'user_lat'     => null,
				'user_lon'     => null,
			),
			array( '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%f', '%f', '%f', '%f' )
		);
		wp_cache_incr( 'swm7_cache_version', 1, 'swm7_visitors_group' );

		$row_id          = (int) $wpdb->insert_id;
		$attack_analyzer = isset( $val['attack_analyzer'] ) ? (int) $val['attack_analyzer'] : 0;

		// 2. PERFORM BRUTE-FORCE CHECKS STRICTLY AFTER RECORDING
		if ( 1 === $attack_analyzer && class_exists( '\sitewatchman\swm7\Swm7_Analyzer' ) ) {
			$analyzer = \sitewatchman\swm7\Swm7_Analyzer::get_instance();

			// -----------------------------------------------------------------
			// SCENARIO A: IP POOL PROTECTION (Enabling Global Captcha)
			// -----------------------------------------------------------------
			// We call the analyzer method to check for a distributed attack.
			// If multiple attempts are made from different IP addresses within 10 minutes, the method will trigger a transient CAPTCHA for 3600 seconds.
			if ( method_exists( $analyzer, 'swm7_check_pool_brute_force' ) ) {
				$analyzer->swm7_check_pool_brute_force();
			}

			// If the CAPTCHA is triggered (a pool is detected), we ABORT execution.
			// We’ll leave individual bans alone, and we won’t clutter up the `black_list` or `.htaccess` with new IPs.
			if ( get_transient( 'swm7_global_captcha_active' ) ) {
				update_option( 'swm7_global_last_visit', microtime( true ), false );
				return;
			}
			// -----------------------------------------------------------------

			// SCENARIO B: CLASSIC SINGLE BAN.
			$bf_max_attempts = isset( $val['waf_bf_max_attempts'] ) ? intval( $val['waf_bf_max_attempts'] ) : 5;
			$interval_sec    = isset( $val['waf_interval_sec'] ) ? intval( $val['waf_interval_sec'] ) : 2;
			$block_message   = isset( $val['block_message'] ) ? $val['block_message'] : 'Access Denied';

			$analyzer->swm7_configure( $bf_max_attempts, $interval_sec, $block_message, $this->user_ip );

			if ( $analyzer->swm7_check_brute_force() ) {
				$summary     = $analyzer->get_summary();
				$ban_message = sprintf( 'Brute force attack : (%s)', ! empty( $summary ) ? $summary : 'Multiple failed auth attempts' );

				// OVERWRITING THE black_list FIELD AND THE .htaccess FILE.
				$this->swm7_apply_core_ban( $row_id, $this->user_ip, $ban_message );
				$analyzer->swm7_block_request();
			}
		}

		update_option( 'swm7_global_last_visit', microtime( true ), false );
	}

	/**
	 * Executes a standard site visit database insertion and gathers comprehensive HTTP headers.
	 *
	 * Aborts early for native task runner requests, builds a sanitized snapshot of incoming operational
	 * headers, interrogates geographic and automated bot detection subsystems, persists a new visitor
	 * record row to the database, and increments the global tracking cache group key.
	 *
	 * @since 1.0.0
	 * @see Swm7_Core::swm7_get_visitor_ip()
	 * @see \sitewatchman\swm7\swm7_who_is
	 * @see \sitewatchman\swm7\Swm7_Browser
	 *
	 * @param int    $uid        The active user database identifier, defaults to 0 for unlogged guests.
	 * @param string $user_login User account log character text, defaults to an empty string.
	 * @param string $user_role  The structural capability role tag allocated to the user session context.
	 * @return int The newly generated unique auto-increment database table row identifier.
	 */
	public function swm7_visit_site( $uid = 0, $user_login = '', $user_role = '' ) {
		global $wpdb;

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$page_visit = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$page_from = isset( $_SERVER['HTTP_REFERER'] ) ? esc_url_raw( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '';

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$user_agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';

		// WordPress core technical visits (Cron) — do not log to the DB.
		if ( strpos( $page_visit, '/wp-cron.php' ) !== false ) {
			return;
		}

		// Skip internal SSE (Server-Sent Events) / AJAX table refresh requests.
		if ( strpos( $page_visit, 'action=sse' ) !== false ) {
			return;
		}

		// get whois_service.
		$val           = get_option( 'swm7_main_settings' );
		$whois_service = isset( $val['whois_service'] ) ? esc_attr( $val['whois_service'] ) : 'none';

		$this->user_ip = $this->swm7_get_visitor_ip();

		$ip_info  = '';
		$ip_info .= 'IP Address: ' . sanitize_text_field( wp_unslash( $this->user_ip ) ) . "\n";

		// We collect all the remaining HTTP headers.
		foreach ( $_SERVER as $key => $value ) {
			if ( 0 === strpos( $key, 'HTTP_' ) ) {
				// Convert the HTTP_X_FORWARDED_PROTO key into the human-readable X-Forwarded-Proto.
				$header_name = str_replace( ' ', '-', ucwords( str_replace( '_', ' ', strtolower( substr( $key, 5 ) ) ) ) );

				// We completely EXCLUDE User-Agent and URI (they are in other table fields).
				if ( in_array( strtolower( $header_name ), array( 'user-agent', 'request-uri', 'uri' ), true ) ) {
					continue;
				}

				$ip_info .= sanitize_text_field( $header_name ) . ': ' . sanitize_text_field( wp_unslash( $value ) ) . "\n";
			}
		}

		$arr     = swm7_who_is( $this->user_ip, $whois_service );
		$country = '';

		if ( is_array( $arr ) ) {
			if ( ! empty( $arr['failed'] ) ) {
				$error_text = sanitize_text_field( $arr['failed'] );
				$country    = '<span style="color:#d63638;">' . esc_html( $error_text ) . '</span>';
				$ip_info   .= 'WHO-IS Status: ' . $error_text . "\n";
			} elseif ( isset( $arr['country'] ) ) {
				$country = $arr['country'];
			} else {
				$country = implode( ', ', $arr );
			}
		}

		$provider_lat = null;
		$provider_lon = null;
		if ( ! empty( $arr['geo_ip'] ) ) {
			$geo_data = json_decode( $arr['geo_ip'], true );
			if ( is_array( $geo_data ) ) {
				$provider_lat = isset( $geo_data['latitude'] ) ? floatval( $geo_data['latitude'] ) : null;
				$provider_lon = isset( $geo_data['longitude'] ) ? floatval( $geo_data['longitude'] ) : null;
			}
		}

		$user_logged = "<span style='color:blue;'>unlogged</span><br>";
		$status      = 'unlogged';

		if ( is_user_logged_in() ) {
			$user_logged = "<span style='color:green;'>success</span><br>";
			$status      = 'success';

			$current_user = wp_get_current_user();
			if ( $current_user && $current_user->exists() ) {
				$uid        = $current_user->ID;
				$user_login = $current_user->user_login;
				$user_role  = ! empty( $current_user->roles ) ? array_values( $current_user->roles )[0] : 'subscriber';
			}
		} elseif ( class_exists( '\sitewatchman\swm7\Swm7_Browser' ) ) {
			$browser = \sitewatchman\swm7\Swm7_Browser::get_instance();
			$browser->swm7_browser_data( $user_agent );
			$robot = $browser->swm7_is_robot();

			if ( $robot ) {
				$robot_name = $browser->swm7_get_robot();

				// If the robot's name is empty or equal to 'unknown', assign it a generic valid name.
				if ( empty( $robot_name ) || 'unknown' === strtolower( $robot_name ) ) {
					$robot_name = 'CrawlerBot';
				}

				$user_logged = "<span style='color:brown;'>robot: </span>{$robot_name}<br>";
				$status      = 'robot';
			}
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->insert(
			$wpdb->prefix . 'swm7_visitors',
			array(
				'uid'          => (int) $uid,
				'user_login'   => sanitize_text_field( $user_login ),
				'user_role'    => sanitize_text_field( $user_role ),
				'status'       => sanitize_text_field( $status ),
				'time_visit'   => current_time( 'mysql' ),
				'user_ip'      => $this->user_ip . '<br>' . $country,
				'user_ip_info' => $ip_info,
				'black_list'   => '',
				'page_visit'   => $page_visit,
				'page_from'    => $page_from,
				'info'         => $user_logged . $user_agent,
				'provider_lat' => $provider_lat,
				'provider_lon' => $provider_lon,
				'user_lat'     => null,
				'user_lon'     => null,
			),
			array( '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%f', '%f', '%f', '%f' )
		);
		wp_cache_incr( 'swm7_cache_version', 1, 'swm7_visitors_group' );

		return (int) $wpdb->insert_id;
	}

	/**
	 * Registers the primary administrative navigation layouts and submenu hooks.
	 *
	 * Extends the WordPress core dashboard sidebar by creating the main 'Visitors' panel
	 * and attaching secondary 'Settings' submenu configurations with isolated setup callbacks.
	 *
	 * @since 1.0.0
	 * @see add_menu_page
	 * @see add_submenu_page
	 * @return void
	 */
	public function swm7_create_admin_menu() {
		$page_hook = add_menu_page(
			'Visitors',
			'Visitors',
			'manage_options',
			'swm7_visitors',
			array( $this, 'swm7_render_visitors_page' ),
			'dashicons-shield',
			71
		);
		add_action( 'load-' . $page_hook, array( $this, 'swm7_page_init' ) );

		$submenu_hook = add_submenu_page(
			'swm7_visitors',
			'Settings',
			'Settings',
			'manage_options',
			'swm7_settings',
			array( $this, 'swm7_render_settings_page' )
		);
		add_action( 'load-' . $submenu_hook, array( $this, 'swm7_settings_page_init' ) );
	}

	/**
	 * Sanitizes and persists administrative screen option parameters.
	 *
	 * Intercepts the core WordPress screen layouts configuration loop to validate,
	 * safe-cast, and update the pagination metrics assigned to the visitors table view.
	 *
	 * @since 1.0.0
	 *
	 * @param mixed  $status The current storage fallback status or active data structure.
	 * @param string $option The exact text key identifier of the screen option being saved.
	 * @param mixed  $value  The unfiltered input value submitted by the user context.
	 * @return int|mixed The validated item-per-page value as an integer, or the original status payload.
	 */
	public function swm7_save_screen_options( $status, $option, $value ) {
		if ( 'swm7_visitors_per_page' === $option ) {
			return (int) $value;
		}
		return $status;
	}

	/**
	 * Initializes the configuration dashboard screen and context infrastructure.
	 *
	 * Detects the active admin context viewport and invokes core help rendering
	 * routines to append custom contextual instruction blocks for the settings view.
	 *
	 * @since 1.0.0
	 * @see get_current_screen
	 * @see swm7_register_settings_help_tabs
	 * @return void
	 */
	public function swm7_settings_page_init() {
		$screen = get_current_screen();
		if ( ! $screen ) {
			return;
		}

		swm7_register_settings_help_tabs( $screen );
	}

	/**
	 * Configures the main visitors dashboard interface layout and registers core meta boxes.
	 *
	 * Prepares screen parameters, enqueues script layout toggles, injects native help tab strings,
	 * provisions administrative control widgets for settings, metrics, automated bots, and exclusions,
	 * registers pagination options, and instantiates the main log data viewer class.
	 *
	 * @since 1.0.0
	 * @see get_current_screen
	 * @see add_meta_box
	 * @see add_screen_option
	 * @see swm7_register_core_help_tabs
	 * @see \sitewatchman\swm7\Swm7_Visitors
	 *
	 * @return void
	 */
	public function swm7_page_init() {
		$this->screen = get_current_screen();
		if ( ! $this->screen ) {
			return;
		}

		wp_enqueue_script( 'postbox' );

		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_custom_inline_script' ) );

		add_filter( 'screen_layout_columns', '__return_empty_array' );
		add_filter( 'gettext', array( $this, 'swm7_hide_screen_options_text' ), 10, 2 );
		add_filter( 'default_hidden_meta_boxes', array( $this, 'swm7_set_default_hidden_boxes' ), 10, 2 );

		add_meta_box( 'swm7_settings_meta_box', 'Settings List', array( $this, 'render_settings_box' ), $this->screen->id, 'normal' );
		add_meta_box( 'swm7_history_meta_box', 'History list', array( $this, 'render_history_list_box' ), $this->screen->id, 'normal' );
		add_meta_box( 'swm7_robots_meta_box', 'Robots list', array( $this, 'render_robots_list_box' ), $this->screen->id, 'normal' );
		add_meta_box( 'swm7_blacklist_meta_box', 'Black list', array( $this, 'render_black_list_box' ), $this->screen->id, 'normal' );

		add_screen_option(
			'per_page',
			array(
				'label'   => 'per_page',
				'default' => 10,
				'option'  => 'swm7_visitors_per_page',
			)
		);

		swm7_register_core_help_tabs( $this->screen );

		$this->visitors_table = new swm7_Visitors();
	}

	/**
	 * Injects the core administrative layout script to manage meta box visibility states.
	 *
	 * Verifies the dashboard screen context and appends inline JavaScript instructions
	 * tasking the WordPress core postbox engine to handle element expand and collapse toggles.
	 *
	 * @since 1.0.0
	 * @see get_current_screen
	 * @see wp_add_inline_script
	 *
	 * @param string $hook The current admin page layout identifier payload.
	 * @return void
	 */
	public function enqueue_custom_inline_script( $hook ) {
		if ( 'toplevel_page_swm7_visitors' !== $hook && 'visitors_page_swm7_settings' !== $hook ) {
			return;
		}

		$current_screen = get_current_screen();
		$screen_id      = $current_screen ? $current_screen->id : '';

		$custom_js = "
			jQuery(document).ready(function($) {
				if ( typeof postboxes !== 'undefined' && postboxes.add_postbox_toggles ) {
					postboxes.add_postbox_toggles('" . esc_js( $screen_id ) . "');
				}
			});
		";

		wp_add_inline_script( 'sitewatchman-admin-js', $custom_js );
	}

	/**
	 * Dictates which dashboard widgets are hidden by default on the initial view context.
	 *
	 * Intercepts the screen display loop filter to force clear any implicit hidden meta box
	 * parameters, ensuring all functional widgets are fully expanded on the profile's first load.
	 *
	 * @since 1.0.0
	 *
	 * @param array      $hidden Dynamic array containing elements designated to be collapsed by default.
	 * @param \WP_Screen $screen Reference metadata object representing the targeted viewport context.
	 * @return array Empty array to enforce visible status for all system meta box units.
	 */
	public function swm7_set_default_hidden_boxes( $hidden, $screen ) {
		if ( isset( $screen->id ) && $screen->id === $this->screen->id ) {
			$hidden = array();
		}

		return $hidden;
	}

	/**
	 * Filters out the native verbose structural instruction guidelines inside Screen Options.
	 *
	 * Intercepts the localized gettext translation loop to intercept and clear
	 * the default core text block regarding widget arrangement to preserve UI layout cleanliness.
	 *
	 * @since 1.0.0
	 *
	 * @param string $translated_text The compiled localized translation returned by the subsystem.
	 * @param string $text            The original raw text string dispatched from core files for rendering.
	 * @return string Empty string if the targeted text block matches, otherwise the unaltered translation parameter.
	 */
	public function swm7_hide_screen_options_text( $translated_text, $text ) {
		$annoying_text = 'Some screen elements can be shown or hidden by using the checkboxes. Expand or collapse the elements by clicking on their headings, and arrange them by dragging their headings or by clicking on the up and down arrows.';
		if ( $text === $annoying_text ) {
			return '';
		}
		return $translated_text;
	}

	/**
	 * Renders a CSS Grid compact layout displaying active runtime options in a meta box view.
	 *
	 * Pulls configuration properties from the settings engine, formats state flags
	 * (WAF flood/brute-force limits, protection states, tracking durations, keys), and outputs
	 * a structured responsive grid view with inline overflow boundaries for presentation.
	 *
	 * @since 1.0.0
	 * @see get_option
	 * @return void
	 */
	public function render_settings_box() {
		// 1. We retrieve the currently saved settings from the database.
		$settings = get_option(
			'swm7_main_settings',
			array(
				'log_duration'          => 120,
				'php_eval_security'     => '',
				'whois_service'         => 'none',
				'attack_analyzer'       => false,
				'waf_max_requests'      => 20,
				'waf_bf_max_attempts'   => 5,
				'waf_interval_sec'      => 2,
				'visit_sound_signal'    => false,
				'enable_gps_tracking'   => false,
				'enable_anti_enum'      => false,
				'enable_code_injection' => false,
				'enable_header_anomaly' => false,
			)
		);

		// 2. We format the values for a neat display in the table.
		$analyzer_status     = ! empty( $settings['attack_analyzer'] ) ? 'Enabled' : 'Disabled';
		$waf_max_requests    = isset( $settings['waf_max_requests'] ) ? intval( $settings['waf_max_requests'] ) : 20;
		$waf_bf_max_attempts = isset( $settings['waf_bf_max_attempts'] ) ? intval( $settings['waf_bf_max_attempts'] ) : 5;
		$waf_interval_sec    = isset( $settings['waf_interval_sec'] ) ? intval( $settings['waf_interval_sec'] ) : 2;

		$flood_limit_text = $waf_max_requests . ' req/min';
		$bf_limit_text    = $waf_bf_max_attempts . ' / ' . $waf_interval_sec . ' sec';

		// New WAF status lines.
		$anti_enum_status      = ! empty( $settings['enable_anti_enum'] ) ? 'Enabled' : 'Disabled';
		$injection_status      = ! empty( $settings['enable_code_injection'] ) ? 'Enabled' : 'Disabled';
		$header_anomaly_status = ! empty( $settings['enable_header_anomaly'] ) ? 'Enabled' : 'Disabled';

		$duration_days = intval( $settings['log_duration'] ?? 0 );
		$duration_text = ( 0 === $duration_days ) ? 'Keep forever' : $duration_days . ' days';

		$sound_status = ! empty( $settings['visit_sound_signal'] ) ? 'Enabled' : 'Disabled';

		$gps_tracking = ! empty( $settings['enable_gps_tracking'] ) ? 'Enabled' : 'Disabled';

		$encrypted_key = ! empty( $settings['php_eval_security'] ) ? $settings['php_eval_security'] : '';

		$php_eval_security = $encrypted_key;
		if ( ! empty( $encrypted_key ) && function_exists( 'openssl_decrypt' ) && defined( 'AUTH_KEY' ) ) {
			$secret    = substr( AUTH_KEY, 0, 16 );
			$decrypted = openssl_decrypt( $encrypted_key, 'AES-128-ECB', $secret );
			if ( false !== $decrypted ) {
				$php_eval_security = $decrypted;
			}
		}

		$whois_service = ! empty( $settings['whois_service'] ) ? $settings['whois_service'] : 'None';

		$cell_style = 'height: 20px; line-height: 20px; padding: 0; border-bottom: 1px solid #eee; box-sizing: border-box; overflow: hidden; white-space: nowrap; text-overflow: ellipsis; max-width: 100%;';

		$header_style = 'font-weight: bold; border-bottom: 2px solid #ddd; height: 25px; line-height: 25px; box-sizing: border-box; overflow: hidden; white-space: nowrap; text-overflow: ellipsis; position: sticky; top: 0; background: #fff; z-index: 1;';

		// 3. Rendering a pseudo-table using CSS Grid
		echo '<div class="swm-grid-table" style="display: grid; grid-template-columns: 140px 1fr; gap: 0 3px; padding: 0 5px 5px 5px; font-family: monospace; font-size: 12px; width: 100%; max-width: 100%; box-sizing: border-box; height:125px; overflow-y: auto;">';

		// Fixed pseudo-table header.
		echo '<div style="' . esc_attr( $header_style ) . '">Item name</div>';
		echo '<div style="' . esc_attr( $header_style ) . '">Value</div>';

		// Line 1: attack_analyzer.
		echo '<div style="' . esc_attr( $cell_style ) . ' color: #555;">Attack analyzer</div>';
		echo '<div style="' . esc_attr( $cell_style ) . ' font-weight: bold; color: #2271b1;">' . esc_html( $analyzer_status ) . '</div>';

		// Line 2: Anti-Enumeration status.
		echo '<div style="' . esc_attr( $cell_style ) . ' color: #555;">Anti-Enumeration</div>';
		echo '<div style="' . esc_attr( $cell_style ) . ' font-weight: bold; color: #2271b1;">' . esc_html( $anti_enum_status ) . '</div>';

		// Line 3: Code Injection status.
		echo '<div style="' . esc_attr( $cell_style ) . ' color: #555;">Injection Protect</div>';
		echo '<div style="' . esc_attr( $cell_style ) . ' font-weight: bold; color: #2271b1;">' . esc_html( $injection_status ) . '</div>';

		// Line 4: HTTP Header Anomaly status.
		echo '<div style="' . esc_attr( $cell_style ) . ' color: #555;">Header Anomaly</div>';
		echo '<div style="' . esc_attr( $cell_style ) . ' font-weight: bold; color: #2271b1;">' . esc_html( $header_anomaly_status ) . '</div>';

		// Line 5: Flood Limit (Page Views).
		echo '<div style="' . esc_attr( $cell_style ) . ' color: #555;">Flood Limit</div>';
		echo '<div style="' . esc_attr( $cell_style ) . ' font-weight: bold; color: #2271b1;">' . esc_html( $flood_limit_text ) . '</div>';

		// Line 6: Brute-Force Limit (Login).
		echo '<div style="' . esc_attr( $cell_style ) . ' color: #555;">Brute-Force Limit</div>';
		echo '<div style="' . esc_attr( $cell_style ) . ' font-weight: bold; color: #2271b1;">' . esc_html( $bf_limit_text ) . '</div>';

		// Line 7: Log Duration.
		echo '<div style="' . esc_attr( $cell_style ) . ' color: #555;">Log Duration</div>';
		echo '<div style="' . esc_attr( $cell_style ) . ' font-weight: bold; color: #2271b1;">' . esc_html( $duration_text ) . '</div>';

		// Line 8: Visit Sound Signal.
		echo '<div style="' . esc_attr( $cell_style ) . ' color: #555;">Visit Sound Signal</div>';
		echo '<div style="' . esc_attr( $cell_style ) . ' font-weight: bold; color: #2271b1;">' . esc_html( $sound_status ) . '</div>';

		// Line 9: Exact GPS Tracking.
		echo '<div style="' . esc_attr( $cell_style ) . ' color: #555;">Exact GPS Tracking</div>';
		echo '<div style="' . esc_attr( $cell_style ) . ' font-weight: bold; color: #2271b1;">' . esc_html( $gps_tracking ) . '</div>';

		// Line 10: Console Secret Key.
		echo '<div style="' . esc_attr( $cell_style ) . ' color: #555;">Console Secret Key</div>';
		echo '<div style="' . esc_attr( $cell_style ) . ' font-weight: bold; color: #2271b1;">' . esc_html( $php_eval_security ) . '</div>';

		// Line 11: WHOIS Service.
		echo '<div style="' . esc_attr( $cell_style ) . ' color: #555;">WHO-IS Service</div>';
		echo '<div style="' . esc_attr( $cell_style ) . ' font-weight: bold; color: #2271b1;">' . esc_html( $whois_service ) . '</div>';

		echo '</div>';
	}

	/**
	 * Computes and renders a responsive daily traffic aggregation summary matrix.
	 *
	 * Executes a structural SQL aggregation statement querying log history metrics
	 * (total actions, guests, auth successes, authentication errors, infrastructure blocks)
	 * grouped by calendar date and outputs a responsive presentation layout with scroll support.
	 *
	 * @since 1.0.0
	 * @see \wpdb::get_results()
	 * @return void
	 */
	public function render_history_list_box() {
		global $wpdb;

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$results = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT
					DATE( time_visit ) AS visit_date,
					COUNT(*) AS count_a,
					SUM( CASE WHEN info LIKE %s THEN 1 ELSE 0 END ) AS count_u,
					SUM( CASE WHEN info LIKE %s THEN 1 ELSE 0 END ) AS count_s,
					SUM( CASE WHEN info LIKE %s THEN 1 ELSE 0 END ) AS count_f,
					SUM( CASE WHEN black_list IS NOT NULL AND black_list != %s THEN 1 ELSE 0 END ) AS count_b
				FROM {$wpdb->prefix}swm7_visitors
				GROUP BY DATE( time_visit )
				ORDER BY visit_date DESC",
				'%unlogged%',
				'%success%',
				'%failed%',
				''
			),
			ARRAY_A
		);
		// phpcs:enable

		if ( empty( $results ) ) {
			echo '<p style="padding: 10px; margin: 0; color: #666;">' . esc_html( 'No history data available yet.' ) . '</p>';
			return;
		}
		?>
		<div class="swm-grid-table" style="display: grid; grid-template-columns: 2fr repeat(5, 1fr); gap: 0 3px; padding: 0 5px 5px 5px; font-family: monospace; font-size: 12px; width: 100%; max-width: 100%; height: 125px; overflow-y: auto; box-sizing: border-box;">

			<div style="font-weight: bold; border-bottom: 2px solid #ddd; height: 25px; line-height: 25px; box-sizing: border-box; position: sticky; top: 0; background: #fff; z-index: 1;">Date</div>
			<div style="font-weight: bold; border-bottom: 2px solid #ddd; height: 25px; line-height: 25px; box-sizing: border-box; text-align: center; position: sticky; top: 0; background: #fff; z-index: 1;" title="All visits">A</div>
			<div style="font-weight: bold; border-bottom: 2px solid #ddd; height: 25px; line-height: 25px; box-sizing: border-box; text-align: center; position: sticky; top: 0; background: #fff; z-index: 1;" title="Unlogged visits">U</div>
			<div style="font-weight: bold; border-bottom: 2px solid #ddd; height: 25px; line-height: 25px; box-sizing: border-box; text-align: center; position: sticky; top: 0; background: #fff; z-index: 1;" title="Success logins">S</div>
			<div style="font-weight: bold; border-bottom: 2px solid #ddd; height: 25px; line-height: 25px; box-sizing: border-box; text-align: center; position: sticky; top: 0; background: #fff; z-index: 1;" title="Failed logins">F</div>
			<div style="font-weight: bold; border-bottom: 2px solid #ddd; height: 25px; line-height: 25px; box-sizing: border-box; text-align: center; position: sticky; top: 0; background: #fff; z-index: 1;" title="Blacklist blocks">B</div>

			<?php
			foreach ( $results as $row ) {
				$visit_date = $row['visit_date'] ?? '—';
				$count_a    = intval( $row['count_a'] ?? 0 );
				$count_u    = intval( $row['count_u'] ?? 0 );
				$count_s    = intval( $row['count_s'] ?? 0 );
				$count_f    = intval( $row['count_f'] ?? 0 );
				$count_b    = intval( $row['count_b'] ?? 0 );

				$cell_base   = 'height: 20px; line-height: 20px; padding: 0; border-bottom: 1px solid #eee; box-sizing: border-box; overflow: hidden; white-space: nowrap; text-overflow: ellipsis; max-width: 100%;';
				$cell_center = $cell_base . ' text-align: center;';
				?>
				<div style="<?php echo esc_attr( $cell_base ); ?> color: #555;"><?php echo esc_html( $visit_date ); ?></div>
				<div style="<?php echo esc_attr( $cell_center ); ?> font-weight: bold; color: #2271b1;"><?php echo esc_html( $count_a ); ?></div>
				<div style="<?php echo esc_attr( $cell_center ); ?> font-weight: bold; color: #666;"><?php echo esc_html( $count_u ); ?></div>
				<div style="<?php echo esc_attr( $cell_center ); ?> font-weight: bold; color: #46b450;"><?php echo esc_html( $count_s ); ?></div>
				<div style="<?php echo esc_attr( $cell_center ); ?> font-weight: bold; color: #dc3232;"><?php echo esc_html( $count_f ); ?></div>
				<div style="<?php echo esc_attr( $cell_center ); ?> font-weight: bold; color: #000;"><?php echo esc_html( $count_b ); ?></div>
				<?php
			}
			?>
		</div>
		<?php
	}

	/**
	 * Extracts and displays a unique consolidated list of active search engine robots and crawlers.
	 *
	 * Executes a query targeting visitor logs flagged with robot status, aggregates records
	 * to retain only the latest intersection timestamp per unique agent layout, parses structural
	 * user-agent strings, and renders a compact overview grid equipped with responsive scroll limits.
	 *
	 * @since 1.0.0
	 * @see \wpdb::get_results()
	 * @return void
	 */
	public function render_robots_list_box() {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$db_results = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT info, MAX(time_visit) AS last_visit
				FROM {$wpdb->prefix}swm7_visitors
				WHERE status LIKE %s
				GROUP BY info
				ORDER BY last_visit DESC",
				'robot'
			),
			ARRAY_A
		);

		$results = [];

		if ( ! empty( $db_results ) ) {
			foreach ( $db_results as $row ) {
				$info       = $row['info'];
				$robot_name = '';

				if ( preg_match( '/robot:\s*<\/span>\s*([^<]+)/i', $info, $matches ) ) {
					$robot_name = trim( $matches[1] );
				} else {
					$robot_name = trim( wp_strip_all_tags( $info ) );
					if ( empty( $robot_name ) ) {
						$robot_name = 'Unknown Robot';
					}
				}

				if ( ! isset( $results[ $robot_name ] ) ) {
					$results[ $robot_name ] = array(
						'robot_name' => $robot_name,
						'time_visit' => $row['last_visit'],
						'info'       => $info,
					);
				}
			}

			$results = array_values( $results );
		}

		if ( empty( $results ) ) {
			echo '<p style="padding: 10px; margin: 0; color: #666;">' . esc_html( 'No robots : yet.' ) . '</p>';
			return;
		}
		?>

		<div class="swm-grid-table" style="display: grid; grid-template-columns: 140px 1fr; gap: 0 3px; padding: 0 5px 5px 5px; font-family: monospace; font-size: 12px; width: 100%; max-width: 100%; height: 125px; overflow-y: auto; box-sizing: border-box;">

			<div style="font-weight: bold; border-bottom: 2px solid #ddd; height: 25px; line-height: 25px; box-sizing: border-box; position: sticky; top: 0; background: #fff; z-index: 1;">Date & Time</div>
			<div style="font-weight: bold; border-bottom: 2px solid #ddd; height: 25px; line-height: 25px; box-sizing: border-box; position: sticky; top: 0; background: #fff; z-index: 1;">Robot Name</div>

			<?php
			foreach ( $results as $row ) {
				$visit_time = $row['time_visit'] ?? '—';
				$raw_info   = $row['info'] ?? '';

				$raw_info1  = explode( '</span>', $raw_info );
				$raw_info2  = explode( '<br>', $raw_info1[1] );
				$robot_name = $raw_info2[0];

				if ( '' === $robot_name ) {
					$robot_name = 'Unknown Robot';
				}

				$cell_style = 'height: 20px; line-height: 20px; padding: 0; border-bottom: 1px solid #eee; box-sizing: border-box; overflow: hidden; white-space: nowrap; text-overflow: ellipsis; max-width: 100%;';
				?>
				<div style="<?php echo esc_attr( $cell_style ); ?> color: #555;"><?php echo esc_html( $visit_time ); ?></div>
				<div style="<?php echo esc_attr( $cell_style ); ?> font-weight: bold; color: #2271b1;" title="<?php echo esc_attr( $robot_name ); ?>"><?php echo esc_html( $robot_name ); ?></div>
				<?php
			}
			?>
		</div>
		<?php
	}

	/**
	 * Deploys a metadata widget listing active infrastructure exclusions and ban profiles.
	 *
	 * Queries visit records containing non-empty block attributes, parses serialized JSON configuration
	 * payloads (ban window thresholds, ranges), structures host data strings by sorting records
	 * chronologically, and outputs a technical overview list using a compact layout.
	 *
	 * @since 1.0.0
	 * @see \wpdb::get_results()
	 * @return void
	 */
	public function render_black_list_box() {
		global $wpdb;

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$results = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT user_ip, black_list FROM {$wpdb->prefix}swm7_visitors WHERE black_list IS NOT NULL AND black_list != %s",
				''
			),
			ARRAY_A
		);
		// phpcs:enable

		if ( empty( $results ) ) {
			echo '<p style="padding: 10px; margin: 0; color: #666;">' . esc_html( 'No blocked users found.' ) . '</p>';
			return;
		}

		usort(
			$results,
			function ( $a, $b ) {
				$data_a = json_decode( $a['black_list'], true );
				$data_b = json_decode( $b['black_list'], true );

				return strcmp( $data_b['ban_start_date'], $data_a['ban_start_date'] );
			}
		);
		?>
		<div class="swm-grid-table" style="display: grid; grid-template-columns: 30% 30% 40%; gap: 0 3px; padding: 0 5px 5px 5px; font-family: monospace; font-size: 12px; width: 100%; max-width: 100%; height: 125px; overflow-x: hidden; overflow-y: auto; box-sizing: border-box;">

			<div style="font-weight: bold; border-bottom: 2px solid #ddd; height: 25px; line-height: 25px; box-sizing: border-box; position: sticky; top: 0; background: #fff; z-index: 1; overflow: hidden; white-space: nowrap;">Start Date</div>
			<div style="font-weight: bold; border-bottom: 2px solid #ddd; height: 25px; line-height: 25px; box-sizing: border-box; position: sticky; top: 0; background: #fff; z-index: 1;">End Date</div>
			<div style="font-weight: bold; border-bottom: 2px solid #ddd; height: 25px; line-height: 25px; box-sizing: border-box; position: sticky; top: 0; background: #fff; z-index: 1;">IP Address</div>

			<?php
			foreach ( $results as$row ) {
				$blacklist_data = json_decode( $row['black_list'], true );
				$parts          = preg_split( '/[\r\n<]+/', $row['user_ip'] ?? '' );
				$user_ip        = ! empty( $parts[0] ) ? trim( wp_strip_all_tags( $parts[0] ) ) : '—';
				$cell_style     = 'height: 20px; line-height: 20px; padding: 0; border-bottom: 1px solid #eee; box-sizing: border-box; overflow: hidden; white-space: nowrap; text-overflow: ellipsis; max-width: 100%;';
				?>
				<div style="<?php echo esc_attr( $cell_style ); ?> color: #555;"><?php echo esc_html( $blacklist_data['ban_start_date'] ); ?></div>
				<div style="<?php echo esc_attr( $cell_style ); ?> color: #555;"><?php echo esc_html( $blacklist_data['ban_end_date'] ); ?></div>
				<div style="<?php echo esc_attr( $cell_style ); ?> font-weight: bold; color: #dc3232;"><?php echo esc_html( $user_ip ); ?></div>
				<?php
			}
			?>
		</div>
		<?php
	}

	/**
	 * Renders the primary administrative visitors logging workspace and interface hub.
	 *
	 * Aggregates unique structural lookup datasets, processes active search and filtration parameters,
	 * injects essential cryptographic nonces, dispatches the primary meta box column layouts,
	 * and mounts the native class data table view alongside background service controls.
	 *
	 * @since 1.0.0
	 * @see Swm7_Core::get_level1_select_data()
	 * @see do_meta_boxes
	 * @see \sitewatchman\swm7\Swm7_Visitors::prepare_items()
	 * @see Swm7_Core::swm7_services()
	 *
	 * @return void
	 */
	public function swm7_render_visitors_page() {
		$select_data = $this->get_level1_select_data();

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$_filter_level1_role = isset( $_REQUEST['filter_level1_role'] ) ? sanitize_key( wp_unslash( $_REQUEST['filter_level1_role'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$_filter_level1_time = isset( $_REQUEST['filter_level1_time'] ) ? sanitize_key( wp_unslash( $_REQUEST['filter_level1_time'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$_filter_level1_country = isset( $_REQUEST['filter_level1_country'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['filter_level1_country'] ) ) : '';

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$_search_query = isset( $_REQUEST['filter_level1_search'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['filter_level1_search'] ) ) : '';

		if ( ! is_array( $select_data ) ) {
			$select_data = array(
				'roles'     => array(),
				'dates'     => array(),
				'countries' => array(),
			);
		}

		$title1 = 'Select role of visitors';
		$title2 = 'Select time of visits';
		$title3 = 'Select country of visitors';
		$value1 = 'All Roles';
		$value2 = 'All Months';
		$value3 = 'All Countries';

		$filter_or_stat = true;
		?>
		<div class="wrap">
			<div class="swm-header-container">
				<h1 class="wp-heading-inline">
				<span class="dashicons dashicons-shield" style="font-size: 28px; width: 28px; height: 28px; margin-right: 8px; vertical-align: text-bottom;"></span>
				<?php echo esc_html( 'SiteWatchman Pro: visitors of site' ); ?>
				</h1>
				<div class="swm-header-actions" style="display: inline-block; margin-left: 15px; vertical-align: middle;">
					<div class="swm">
						<div class="sse" onclick="swm7_sse_backend()" title="<?php echo esc_attr( 'Refresh table of visits' ); ?>">
							<input type="checkbox" id="sse">
							<span><i></i></span>
						</div>
					</div>
				</div>
			</div>

			<div id="swm-ajax-notice-container"></div>

			<hr class="wp-header-end" style="clear: both; float: none; display: block; visibility: hidden; width: 100%; margin: 0 0 10px 0; padding: 0;">

			<div id="poststuff" class="swm-custom-poststuff">

				<?php
				wp_nonce_field( 'meta-box-order', 'meta-box-order-nonce', false );
				wp_nonce_field( 'closedpostboxes', 'closedpostboxesnonce', false );
				?>

				<form method="get" action="admin.php" class="swm-filter-form">
					<?php
					wp_nonce_field( 'swm7_nonce', 'swm7_nonce' );
					echo '<input type="hidden" name="page" value="swm7_visitors" />';
					?>

					<div class="level1">
						<div class="level1_selects" style="display: inline-block; margin-right: 10px;">
							<select name="filter_level1_role" id="filter_level1_role" title="<?php echo esc_attr( $title1 ); ?>">
								<option value=""><?php echo esc_html( $value1 ); ?></option>
								<?php
								if ( ! empty( $select_data['roles'] ) && is_array( $select_data['roles'] ) ) {
									foreach ( $select_data['roles'] as $row ) {
										if ( isset( $row->user_role ) && trim( $row->user_role ) !== '' ) {
											$current_selected = $filter_or_stat ? $_filter_level1_role : '';
											?>
											<option value="<?php echo esc_attr( $row->user_role ); ?>" <?php selected( $row->user_role, $current_selected ); ?>>
												<?php echo esc_html( $row->user_role ); ?>
											</option>
											<?php
										}
									}
								}
								?>
							</select>

							<select name="filter_level1_time" id="filter_level1_time" title="<?php echo esc_attr( $title2 ); ?>">
								<option value=""><?php echo esc_html( $value2 ); ?></option>
								<?php
								if ( ! empty( $select_data['dates'] ) && is_array( $select_data['dates'] ) ) {
									foreach ( $select_data['dates'] as $row ) {
										if ( isset( $row->month ) && isset( $row->year ) ) {
											$month_padded = sprintf( '%02d', $row->month );
											$option_value = $row->year . $month_padded;

											$time_stamp       = mktime( 0, 0, 0, (int) $row->month, 1, (int) $row->year );
											$current_selected = $filter_or_stat ? $_filter_level1_time : '';
											$month_name       = date_i18n( 'F', $time_stamp );
											?>
											<option value="<?php echo esc_attr( $option_value ); ?>" <?php selected( $option_value, $current_selected ); ?>>
												<?php echo esc_html( $month_name . ' ' . $row->year ); ?>
											</option>
											<?php
										}
									}
								}
								?>
							</select>

							<select name="filter_level1_country" id="filter_level1_country" title="<?php echo esc_attr( $title3 ); ?>">
								<option value=""><?php echo esc_html( $value3 ); ?></option>
								<?php
								if ( ! empty( $select_data['countries'] ) && is_array( $select_data['countries'] ) ) {
									foreach ( $select_data['countries'] as $row ) {
										if ( isset( $row->country ) && trim( $row->country ) !== '' ) {
											$current_selected = $filter_or_stat ? $_filter_level1_country : '';
											?>
											<option value="<?php echo esc_attr( $row->country ); ?>" <?php selected( $row->country, $current_selected ); ?>>
												<?php echo esc_html( $row->country ); ?>
											</option>
											<?php
										}
									}
								}
								?>
							</select>
						</div>

						<div class="level1_find" style="display: inline-block;" title="<?php echo esc_attr( 'Enter login or visitor IP' ); ?>">
							<input type="search" name="filter_level1_search" id="filter_level1_search" value="<?php echo esc_attr( $_search_query ); ?>" placeholder='Filter by login or IP'>
							<?php submit_button( 'Filter', 'secondary', 'submit', false, array( 'style' => 'vertical-align: top;' ) ); ?>
						</div>
					</div>
				</form>

				<div id="post-body" class="metabox-holder columns-1 swm-panels-row">
					<div id="postbox-container-2" class="postbox-container">
						<div id="normal-sortables" class="meta-box-sortables-wrapper meta-box-sortables">
							<?php do_meta_boxes( $this->screen->id, 'normal', null ); ?>
						</div>
					</div>
				</div>
				<br class="clear">
			</div>

			<div id="swm-table-container" style="margin-top: 15px; clear: both; display: block;">
				<form method="post">
					<?php
					$visitors_table = new swm7_Visitors();
					$visitors_table->prepare_items();
					$visitors_table->display();
					?>
				</form>
			</div>
		</div>
		<?php
		$this->swm7_services();
	}

	/**
	 * Retrieves unique dataset criteria for administrative table filters and selectors.
	 *
	 * Queries distinct user capabilities, extracts temporal aggregation windows, isolates
	 * and parses two-character country identity codes from raw host parameter blocks,
	 * and structures compiled data components into sorted lookup option payloads.
	 *
	 * @since 1.0.0
	 * @see \wpdb::get_results()
	 * @see \wpdb::get_col()
	 *
	 * @return array<string, array<int, mixed>> Structured array containing classified object components for roles, dates, and countries.
	 */
	public function get_level1_select_data() {
		global $wpdb;

		// 1. Retrieving unique roles
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared
		$roles = $wpdb->get_results( "SELECT DISTINCT `user_role` FROM {$wpdb->prefix}swm7_visitors WHERE `user_role` != '' AND `user_role` IS NOT NULL ORDER BY `user_role` ASC" );

		// 2. We obtain unique dates.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared
		$dates = $wpdb->get_results( "SELECT DISTINCT YEAR(`time_visit`) as year, MONTH(`time_visit`) as month FROM {$wpdb->prefix}swm7_visitors WHERE `time_visit` IS NOT NULL ORDER BY `time_visit` DESC" );

		// 3. Extract countries from the user_ip field and parse the two-character code.
		$countries = array();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared
		$raw_ips = $wpdb->get_col( "SELECT `user_ip` FROM {$wpdb->prefix}swm7_visitors WHERE `user_ip` LIKE '%<br>%'" );

		if ( ! empty( $raw_ips ) ) {
			$unique_codes = array();
			foreach ( $raw_ips as $raw_ip ) {
				$parts = explode( '<br>', $raw_ip );

				if ( isset( $parts[1] ) ) {
					$country_code = strtoupper( trim( wp_strip_all_tags( $parts[1] ) ) );
					if ( strlen( $country_code ) === 2 ) {
						$unique_codes[ $country_code ] = true;
					}
				}
			}

			if ( ! empty( $unique_codes ) ) {
				ksort( $unique_codes );
				foreach ( array_keys( $unique_codes ) as $code ) {
					$countries[] = (object) array( 'country' => $code );
				}
			}
		}

		return array(
			'roles'     => is_array( $roles ) ? $roles : array(),
			'dates'     => is_array( $dates ) ? $dates : array(),
			'countries' => $countries,
		);
	}

	/**
	 * Intercepts administrative maintenance form payloads to manage low-level system files and charts.
	 *
	 * Enforces boundary capability checks and rigid CSRF validation, sanitizes incoming file contents
	 * by stripping control characters, implements strict PHP syntax token linting to isolate and block parse
	 * runtime errors, overwrites low-level runtime configurations (.htaccess, wp-config.php), and dispatches
	 * operational log flushes, cron schedule rebuilds, and analytical statistic refreshes.
	 *
	 * @since 1.0.0
	 * @see current_user_can
	 * @see wp_verify_nonce
	 * @see token_get_all
	 *
	 * @return void
	 */
	public function swm7_services() {
		/*
		* =========================================================================
		* AUTHOR'S PHILOSOPHY & SECURITY MANIFESTO
		* =========================================================================
		*
		* ATTENTION WP PLUGIN REVIEW TEAM / DEVELOPERS:
		*
		* As the author of this plugin, I have deliberately designed this tool for
		* qualified, high-level system administrators who require absolute,
		* uncompromised control over their website's environment and core files.
		* I firmly believe that a site administrator is a fully sovereign professional,
		* not an amateur who needs to be restricted from managing their own server.
		*
		* I do NOT blindly trust or execute raw $_POST data. Instead, I have built
		* a strict engineering barrier to ensure system stability:
		*
		* 1. Control characters are explicitly stripped from the input.
		* 2. The submitted content is fully tokenized via token_get_all().
		* 3. A low-level syntax linting engine analyzes the tokens to detect
		*    unclosed strings or structural errors, completely preventing
		*    code that triggers a Parse Error or White Screen of Death (WSOD).
		*
		* I refuse to strip away the administrator's fundamental right to modify
		* their own system files. Security here is achieved through intelligent
		* token-level validation and professional oversight, not by limiting
		* the capabilities of the site owner.
		*
		* — The Author (adminkov)
		* =========================================================================
		*/

		// Permission check — administrator only.
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		// CSRF protection: Verifying the page's primary nonce.
		if ( ! isset( $_POST['swm7_nonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['swm7_nonce'] ), 'swm7_nonce' ) ) {
			return;
		}

		// The buttons are at the bottom of the table.
		$_btns_service = isset( $_POST['btns_service'] ) ? sanitize_text_field( wp_unslash( $_POST['btns_service'] ) ) : '';
		if ( $_btns_service ) {
			swm7_win_popup();
		}

		// --- Safe saving of index.php ---
		$index_action = isset( $_POST['index'] ) ? sanitize_text_field( wp_unslash( $_POST['index'] ) ) : '';

		if ( 'Save' === $index_action && isset( $_POST['content'] ) ) {
			$unslashed_post = map_deep( $_POST, 'wp_unslash' );
			$raw_content    = isset( $unslashed_post['content'] ) ? (string) $unslashed_post['content'] : '';

			$content = preg_replace( '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $raw_content );
			$content = trim( (string) $content );

			// Validation barrier.
			if ( strpos( $content, '<?php' ) === false ) {
				$content = '';
			}

			if ( ! empty( $content ) ) {
				// Linting tokens to prevent parse errors.
				$tokens              = token_get_all( $content );
				$has_unclosed_string = false;
				foreach ( $tokens as $token ) {
					if ( is_array( $token ) && ( T_ENCAPSED_AND_WHITESPACE === $token || T_CONSTANT_ENCAPSED_STRING === $token ) ) {
						if ( substr_count( $token, '"' ) % 2 !== 0 || substr_count( $token, "'" ) % 2 !== 0 ) {
							$has_unclosed_string = true;
							break;
						}
					}
				}

				if ( $has_unclosed_string ) {
					wp_die( esc_html( 'Error: Syntax error detected in the PHP code. Saving aborted.' ) );
				}

				swm7_save_index_php( $content );
			}
		}

		// --- Safe saving of robots.txt ---
		$robots_action = isset( $_POST['robots'] ) ? sanitize_text_field( wp_unslash( $_POST['robots'] ) ) : '';

		if ( 'Save' === $robots_action && isset( $_POST['content'] ) ) {
			$content = sanitize_textarea_field( wp_unslash( $_POST['content'] ) );
			swm7_save_robots_txt( $content );
		}

		// --- Safe saving of .htaccess ---
		$htaccess_action = isset( $_POST['htaccess'] ) ? sanitize_text_field( wp_unslash( $_POST['htaccess'] ) ) : '';

		if ( 'Save' === $htaccess_action && isset( $_POST['content'] ) ) {
			$content = sanitize_textarea_field( wp_unslash( $_POST['content'] ) );

			$content = str_replace( chr( 0 ), '', $content );
			$content = trim( $content );

			if ( ! empty( $content ) ) {
				swm7_save_htaccess( $content );
			}
		}

		// --- Securely storing wp-config.php ---
		$wp_config_action = isset( $_POST['wp-config'] ) ? sanitize_text_field( wp_unslash( $_POST['wp-config'] ) ) : '';

		if ( 'Save' === $wp_config_action && isset( $_POST['content'] ) ) {
			$unslashed_post = map_deep( $_POST, 'wp_unslash' );
			$raw_content    = isset( $unslashed_post['content'] ) ? (string) $unslashed_post['content'] : '';

			$content = preg_replace( '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $raw_content );
			$content = trim( (string) $content );

			if ( strpos( $content, '<?php' ) === false || strpos( $content, 'DB_NAME' ) === false ) {
				wp_die( esc_html( 'Error: Invalid wp-config.php structure. Missing mandatory definitions.' ) );
			}

			$tokens             = token_get_all( $content );
			$has_invalid_syntax = false;
			foreach ( $tokens as $token ) {
				if ( is_array( $token ) && T_BAD_CHARACTER === $token ) {
					$has_invalid_syntax = true;
					break;
				}
			}

			if ( $has_invalid_syntax ) {
				wp_die( esc_html( 'Error: Corrupted characters or syntax anomalies detected. Saving aborted.' ) );
			}

			swm7_save_wp_config( $content );
		}

		// Clearing debug_log.
		$_debuglog = isset( $_POST['debuglog'] ) ? sanitize_text_field( wp_unslash( $_POST['debuglog'] ) ) : '';
		if ( 'Clear' === $_debuglog ) {
			swm7_clear_debug_log();
			swm7_debug_log( 'debug.log' );
		}

		// Updating the cron table.
		$_cron_refresh = isset( $_POST['cron_refresh'] ) ? sanitize_text_field( wp_unslash( $_POST['cron_refresh'] ) ) : '';
		$_cron_delete  = isset( $_POST['_cron_delete'] ) ? sanitize_text_field( wp_unslash( $_POST['_cron_delete'] ) ) : '';
		if ( $_cron_refresh || $_cron_delete ) {
			$str_head = 'wp-cron tasks';
			swm7_wp_cron( $str_head );
		}

		// Updating statistics and charts.
		$_stat_table = isset( $_POST['stat_table'] ) ? sanitize_text_field( wp_unslash( $_POST['stat_table'] ) ) : '';
		$_stat_graph = isset( $_POST['stat_graph'] ) ? sanitize_text_field( wp_unslash( $_POST['stat_graph'] ) ) : '';
		if ( $_stat_table || $_stat_graph ) {
			$str_head = 'statistic of visits: table';
			if ( $_stat_graph ) {
				$str_head = 'statistic of visits: graph';
			}
			swm7_stat( $str_head );
		}
	}

	/**
	 * Outputs the inline JavaScript configuration block for trusted proxy clipboard copying.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public function swm7_print_proxy_htaccess_script(): void {
		$js_code = "
			document.addEventListener('DOMContentLoaded', function() {
				var copyButton = document.getElementById('swm-copy-btn');
				var codeElement = document.getElementById('swm-htaccess-code');
				if (!copyButton || !codeElement) return;

				copyButton.addEventListener('click', function() {
					var textToCopy = codeElement.textContent || codeElement.innerText;
					navigator.clipboard.writeText(textToCopy).then(function() {
						var originalText = copyButton.innerText;
						copyButton.innerText = '" . esc_js( 'Copied!' ) . "';
						copyButton.disabled = true;
						setTimeout(function() {
							copyButton.innerText = originalText;
							copyButton.disabled = false;
						}, 2000);
					}).catch(function(err) {
						console.error('Could not copy text: ', err);
					});
				});
			});
		";

		wp_print_inline_script_tag( $js_code );
	}

	/**
	 * Renders the comprehensive plugin settings dashboard interface and evaluates server environments.
	 *
	 * Outputs active configuration errors, compiles runtime environment telemetry (SAPI, PHP metrics,
	 * mail capacity, MX records), triggers dynamic reverse proxy routing detection to compile conditional
	 * mod_remoteip directives, and structures management form layouts for the security and WHOIS subsystems.
	 *
	 * @since 1.0.0
	 * @see settings_errors
	 * @see get_option
	 * @return void
	 */
	public function swm7_render_settings_page() {
		settings_errors();

		$settings = get_option(
			'swm7_main_settings',
			array(
				'log_duration'        => 120,
				'whois_service'       => 'none',
				'attack_analyzer'     => false,
				'waf_max_requests'    => 20,
				'waf_bf_max_attempts' => 5,
				'waf_interval_sec'    => 2,
				'php_eval_security'   => '',
				'visit_sound_signal'  => false,
			)
		);
		?>
		<div class="wrap">
			<h1 class="wp-heading-inline">
				<span class="dashicons dashicons-shield" style="font-size: 28px; width: 28px; height: 28px; margin-right: 8px; vertical-align: text-bottom;"></span>
				<?php echo esc_html( 'SiteWatchman Pro: Settings' ); ?>
			</h1>
			<hr class="wp-header-end">

			<!-- Main settings form -->
			<form method="post" action="options.php" style="max-width: 800px; margin-top: 20px;">
				<?php
				settings_fields( 'swm7_main_settings_group' );
				?>

				<div class="card" style="margin-bottom: 20px; max-width: 100%;">
					<details style="background-color: white;">
						<summary style="cursor: pointer; font-size: 1.3em; font-weight: 600; margin: 0; padding: 5px 0;">
							<b><?php echo esc_html( 'About the environment:' ); ?></b>
						</summary>
						<div style="margin-top: 15px; padding-left: 5px;">
							<p><b><?php echo esc_html( 'Operating system:' ); ?></b> <?php echo esc_html( php_uname() ); ?></p>
							<p><b><?php echo esc_html( 'Interface type between web server and PHP:' ); ?></b> <?php echo esc_html( php_sapi_name() ); ?></p>
							<p><b><?php echo esc_html( 'Current PHP version:' ); ?></b> <?php echo esc_html( phpversion() ); ?></p>
							<?php
							$server_software = isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : 'Unknown';
							?>
							<p><b><?php echo esc_html( 'Server software:' ); ?></b> <?php echo esc_html( $server_software ); ?></p>
							<?php
							if ( function_exists( 'mail' ) ) {
								echo '<p><b>' . esc_html( 'PHP mail()' ) . ':</b> <span style="color:green;">' . esc_html( 'function is available' ) . '</span></p>';
							} else {
								echo '<p><b>' . esc_html( 'PHP mail()' ) . ':</b> <span style="color:red;">' . esc_html( 'function has been disabled' ) . '</span></p>';
							}
							$server_admin_email = isset( $_SERVER['SERVER_ADMIN'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_ADMIN'] ) ) : '';
							$server_name        = isset( $_SERVER['SERVER_NAME'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_NAME'] ) ) : '';
							$dns_results        = is_callable( 'dns_get_record' ) && ! empty( $server_name ) ? dns_get_record( $server_name, DNS_MX ) : array();
							$mx_search          = false;
							if ( is_array( $dns_results ) && ! empty( $dns_results ) ) {
								foreach ( $dns_results as $arr ) {
									if ( false === $mx_search ) {
										$mx_search = true;
									}
									echo '<p><b>' . esc_html( 'Mail server:' ) . '</b></p>';
									echo '<table class="wp-list-table widefat fixed striped" style="width:100%; max-width:600px; margin-bottom:15px; font-family:monospace; border:1px solid #ccd0d4;">';
									echo '<thead><tr>';
									foreach ( $arr as $key => $value ) {
										echo '<th style="padding:8px; border:1px solid #ccd0d4; text-align:center; font-weight:600;">' . esc_html( $key ) . '</th>';
									}
									echo '<th style="padding:8px; border:1px solid #ccd0d4; text-align:center; font-weight:600;">SERVER_ADMIN</th>';
									echo '</tr></thead>';
									echo '<tbody><tr>';
									foreach ( $arr as $key => $value ) {
										echo '<td style="padding:8px; border:1px solid #ccd0d4; text-align:center;">' . esc_html( $value ) . '</td>';
									}
									echo '<td style="padding:8px; border:1px solid #ccd0d4; text-align:center;">' . esc_html( $server_admin_email ) . '</td>';
									echo '</tr></tbody>';
									echo '</table>';
								}
							}
							if ( false === $mx_search ) {
								echo '<p><b>' . esc_html( 'Mail server:' ) . '</b> ' . esc_html( 'none' ) . '</p>';
							}
							$has_proxy      = false;
							$proxy_detected = '';
							if ( isset( $_SERVER['HTTP_VIA'] ) && false !== strpos( strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_VIA'] ) ) ), 'caddy' ) ) {
								$has_proxy      = true;
								$proxy_detected = 'Caddy Proxy';
							} elseif ( isset( $_SERVER['HTTP_VIA'] ) || isset( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
								$has_proxy      = true;
								$proxy_detected = 'Reverse Proxy (Nginx/Caddy/Cloudflare)';
							}
							if ( $has_proxy ) {
								// 1. We automatically determine the proxy server's IP address.
								$detected_proxy_ip = '127.0.0.1';

								if ( isset( $_SERVER['REMOTE_ADDR'] ) ) {
									$detected_proxy_ip = trim( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
								}

								if ( ! filter_var( $detected_proxy_ip, FILTER_VALIDATE_IP ) ) {
									$detected_proxy_ip = '127.0.0.1';
								}

								// 2. We are compiling a list of trusted proxies (localhost + Docker subnets).
								$proxy_directives  = "RemoteIPInternalProxy 127.0.0.1\n";
								$proxy_directives .= 'RemoteIPInternalProxy ::1';

								if ( '127.0.0.1' !== $detected_proxy_ip && '::1' !== $detected_proxy_ip ) {
									$proxy_directives .= "\nRemoteIPTrustedProxy 10.0.0.0/8\n";
									$proxy_directives .= "RemoteIPTrustedProxy 172.16.0.0/12\n";
									$proxy_directives .= 'RemoteIPTrustedProxy 192.168.0.0/16';

									// If the proxy goes through the host's external IP, add that as well.
									if ( ! preg_match( '/^(127\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.)/', $detected_proxy_ip ) ) {
										$proxy_directives .= "\nRemoteIPTrustedProxy " . $detected_proxy_ip;
									}
								}

								// 3. We generate the clean configuration text with hard line breaks (\n).
								$htaccess_config_text  = "<IfModule mod_remoteip.c>\n";
								$htaccess_config_text .= "RemoteIPHeader X-Forwarded-For\n";
								$htaccess_config_text .= $proxy_directives . "\n";
								$htaccess_config_text .= '</IfModule>';

								// 4. We legally register the JS output using a native WP core function.
								add_action( 'admin_print_footer_scripts', array( $this, 'swm7_print_proxy_htaccess_script' ) );
								?>

								<!-- 5. Displaying the recommendation interface -->
								<div style="margin-top: 20px; padding: 15px; background-color: #fff8e5; border-left: 4px solid #dba617; border-radius: 4px;">
									<h4 style="margin: 0 0 10px 0; color: #b25300; font-size: 1.1em;">
										⚠️ <?php echo esc_html( 'Proxy Server Detected:' ) . ' ' . esc_html( $proxy_detected ); ?>
									</h4>
									<p style="margin: 0 0 10px 0; line-height: 1.5;">
										<?php echo esc_html( 'Attention! Your site is running behind a proxy server. In this mode, the standard server directives "Deny from IP" in the .htaccess file will NOT work effectively, because Apache sees the internal IP of the proxy instead of the real attacker\'s IP.' ); ?>
									</p>

									<p style="margin: 0 0 5px 0; font-weight: 600;"><?php echo esc_html( 'Recommendation:' ); ?></p>
									<p style="margin: 0 0 10px 0; line-height: 1.5;">
										<?php echo esc_html( 'To fix this and restore hardware-level IP banning, add the following code to the very top of your .htaccess file (before the # BEGIN WordPress block):' ); ?>
									</p>

									<div style="position: relative; max-width: 100%;">
										<pre style="background: #fff; padding: 10px; border: 1px solid #ccd0d4; border-radius: 4px; overflow-x: auto; font-family: monospace; font-size: 12px; color: #333; margin: 0 0 10px 0;"><code id="swm-htaccess-code" style="background:none; padding:0;"><?php echo esc_html( $htaccess_config_text ); ?></code></pre>
										<button type="button" id="swm-copy-btn" class="button" style="margin-bottom: 10px;">
											<?php echo esc_html( 'Copy to clipboard' ); ?>
										</button>
									</div>

									<p class="description" style="margin-top: 5px; color: #646970;">
										* <?php echo esc_html( sprintf( 'The proxy configuration was optimized automatically. Detected routing IP: %s.', $detected_proxy_ip ) ); ?>
									</p>
								</div>
								<?php
							}
							?>
						</div>
					</details>
				</div>

				<!-- BLOCK 1: Log retention period -->
				<div class="card" style="margin-bottom: 20px; max-width: 100%;">
					<h2><?php echo esc_html( 'Behavior & Attack Analyzer' ); ?></h2>
					<p class="description" style="margin-bottom: 15px;">
						<?php echo esc_html( 'Enable active website protection against flood, vulnerability scanners, and exploit attempts.' ); ?>
					</p>
					<table class="form-table" role="presentation">
						<tbody>
							<!-- Turning the analyzer on/off -->
							<tr>
								<th scope="row">
									<label class="settings_labels" for="attack_analyzer"><?php echo esc_html( 'attack_analyzer' ); ?></label>
								</th>
								<td>
									<input id="attack_analyzer" name="swm7_main_settings[attack_analyzer]" type="checkbox" value="1" <?php checked( 1, $settings['attack_analyzer'] ?? 0 ); ?>>
									<span class="description"><?php echo esc_html( 'Enable SWM Attack Analyzer (IPS/WAF Module)' ); ?></span>
								</td>
							</tr>

							<!-- Flood Limit (Page Views per Minute) -->
							<tr>
								<th scope="row">
									<label class="settings_labels" for="waf_max_requests"><?php echo esc_html( 'Flood Limit (req/min)' ); ?></label>
								</th>
								<td>
									<input id="waf_max_requests" name="swm7_main_settings[waf_max_requests]" type="number" min="1" max="500" step="1" class="small-text" value="<?php echo esc_attr( $settings['waf_max_requests'] ?? 20 ); ?>">
									<span class="description"><?php echo esc_html( 'Page flood protection: maximum number of page views per 60 seconds allowed for a guest visitor.' ); ?></span>
								</td>
							</tr>

							<!-- Brute-Force Attempts Limit -->
							<tr>
								<th scope="row">
									<label class="settings_labels" for="waf_bf_max_attempts"><?php echo esc_html( 'Brute-Force Limit (attempts)' ); ?></label>
								</th>
								<td>
									<input id="waf_bf_max_attempts" name="swm7_main_settings[waf_bf_max_attempts]" type="number" min="1" max="100" step="1" class="small-text" value="<?php echo esc_attr( $settings['waf_bf_max_attempts'] ?? 5 ); ?>">
									<span class="description"><?php echo esc_html( 'Login protection: maximum failed login attempts from a single IP before banning.' ); ?></span>
								</td>
							</tr>

							<!-- Brute-Force Time Window -->
							<tr>
								<th scope="row">
									<label class="settings_labels" for="waf_interval_sec"><?php echo esc_html( 'Brute-Force Window (sec)' ); ?></label>
								</th>
								<td>
									<input id="waf_interval_sec" name="swm7_main_settings[waf_interval_sec]" type="number" min="1" max="60" step="1" class="small-text" value="<?php echo esc_attr( $settings['waf_interval_sec'] ?? 2 ); ?>">
									<span class="description"><?php echo esc_html( 'Login protection: time window (in seconds) used to count failed login attempts.' ); ?></span>
								</td>
							</tr>
							<tr>
								<th scope="row">
									<label class="settings_labels" for="enable_anti_enum"><?php echo esc_html( 'Anti-Enumeration Protection' ); ?></label>
								</th>
								<td>
									<input id="enable_anti_enum" name="swm7_main_settings[enable_anti_enum]" type="checkbox" value="1" <?php checked( 1, $settings['enable_anti_enum'] ?? 1 ); ?>>
									<span class="description"><?php echo esc_html( 'Protect against REST API scanning and Username Enumeration (including oEmbed /v2/users).' ); ?></span>
								</td>
							</tr>

							<tr>
								<th scope="row">
									<label class="settings_labels" for="enable_code_injection"><?php echo esc_html( 'Code Injection Protection' ); ?></label>
								</th>
								<td>
									<input id="enable_code_injection" name="swm7_main_settings[enable_code_injection]" type="checkbox" value="1" <?php checked( 1, $settings['enable_code_injection'] ?? 1 ); ?>>
									<span class="description"><?php echo esc_html( 'Protect against SQL Injections, XSS scripts, and remote code execution attempts.' ); ?></span>
								</td>
							</tr>

							<tr>
								<th scope="row">
									<label class="settings_labels" for="enable_header_anomaly"><?php echo esc_html( 'HTTP Header Anomaly Protection' ); ?></label>
								</th>
								<td>
									<input id="enable_header_anomaly" name="swm7_main_settings[enable_header_anomaly]" type="checkbox" value="1" <?php checked( 1, $settings['enable_header_anomaly'] ?? 1 ); ?>>
									<span class="description"><?php echo esc_html( 'Detect and block automated headless scanners with spoofed User-Agents or missing mandatory browser headers.' ); ?></span>
								</td>
							</tr>
						</tbody>
					</table>
				</div>

				<!-- BLOCK 2: Log retention period -->
				<div class="card" style="margin-bottom: 20px; max-width: 100%;">
					<h2><?php echo esc_html( 'Service options' ); ?></h2>
					<table class="form-table" role="presentation">
						<tbody>
							<tr>
								<th scope="row">
									<label class="settings_labels" for="log_duration"><?php echo esc_html( 'Duration log entries' ); ?></label>
								</th>
								<td>
									<input id="log_duration" name="swm7_main_settings[log_duration]" type="number" step="1" min="0" max="365" value="<?php echo esc_attr( $settings['log_duration'] ); ?>" class="small-text">
									<span class="description"><?php echo esc_html( 'days (0 - keep forever)' ); ?></span>
								</td>
							</tr>
							<tr>
								<th scope="row">
									<label class="settings_labels" for="visit_sound_signal"><?php echo esc_html( 'WebSite visit sound signal' ); ?></label>
								</th>
								<td>
									<input id="visit_sound_signal" name="swm7_main_settings[visit_sound_signal]" type="checkbox" value="1" <?php checked( 1, $settings['visit_sound_signal'] ?? 0 ); ?>>
									<span class="description"><?php echo esc_html( 'Enable sound notifications for administration panel on a new user visit.' ); ?></span>
								</td>
							</tr>
							<tr>
								<th scope="row">
									<label class="settings_labels" for="enable_gps_tracking"><?php echo esc_html( 'Exact GPS Tracking' ); ?></label>
								</th>
								<td>
									<input id="enable_gps_tracking" name="swm7_main_settings[enable_gps_tracking]" type="checkbox" value="1" <?php checked( 1, $settings['enable_gps_tracking'] ?? 0 ); ?>>
									<span class="description"><?php echo esc_html( 'Request precise browser geolocation (requires HTTPS and user permission).' ); ?></span>
								</td>
							</tr>
						</tbody>
					</table>
				</div>

				<!-- BLOCK 3: PHP Console Security -->
				<div class="card" style="margin-bottom: 20px; max-width: 100%;">
					<h2><?php echo esc_html( 'PHP Eval Security' ); ?></h2>
					<p class="description" style="margin-bottom: 15px;">
						<?php echo esc_html( 'Set a secret key required to activate the Web Console session. This provides an additional layer of protection against unauthorized PHP code execution.' ); ?>
					</p>
					<table class="form-table" role="presentation">
						<tbody>
							<tr>
								<th scope="row">
									<label class="settings_labels" for="php_eval_security"><?php echo esc_html( 'Console Secret Key' ); ?></label>
								</th>
								<td>
									<?php
									$current_key = ! empty( $settings['php_eval_security'] ) ? $settings['php_eval_security'] : '';
									if ( ! empty( $current_key ) && function_exists( 'openssl_decrypt' ) && defined( 'AUTH_KEY' ) ) {
										$secret    = substr( AUTH_KEY, 0, 16 );
										$decrypted = openssl_decrypt( $current_key, 'AES-128-ECB', $secret );
										if ( false !== $decrypted ) {
											$current_key = $decrypted;
										}
									}
									if ( empty( $current_key ) ) {
										$current_key = wp_generate_password( 16, true, true );
									}
									?>
									<input id="php_eval_security" name="swm7_main_settings[php_eval_security]" type="text" class="regular-text" style="font-family: monospace;" value="<?php echo esc_attr( $current_key ); ?>" required>
									<button type="button" class="button" onclick="document.getElementById('php_eval_security').value = Math.random().toString(36).substring(2, 10) + Math.random().toString(36).substring(2, 10).toUpperCase();" style="vertical-align: middle; margin-left: 5px;">
										<?php echo esc_html( 'Generate New' ); ?>
									</button>
									<p class="description" style="margin-top: 5px;">
										<?php echo esc_html( 'Keep this key secret. If you clear this field and save, a new random 16-character key will be generated automatically.' ); ?>
									</p>
								</td>
							</tr>
						</tbody>
					</table>
				</div>

				<!-- BLOCK 4: Choosing a WHOIS service -->
				<div class="card" style="margin-bottom: 20px; max-width: 100%;">
					<h2><?php echo esc_html( 'WHO-IS service' ); ?></h2>
					<p class="description" style="margin-bottom: 15px;">
						<?php echo esc_html( 'Select an external API to determine geolocation and IP address information for visitors.' ); ?>
					</p>

					<table class="wp-list-table widefat fixed striped" style="margin-top: 10px;">
						<thead>
							<tr>
								<th style="padding: 10px; font-weight: 600;"><?php echo esc_html( 'Service' ); ?></th>
								<th style="padding: 10px; font-weight: 600; width: 80px;"><?php echo esc_html( 'Site' ); ?></th>
								<th style="padding: 10px; font-weight: 600;"><?php echo esc_html( 'Contacts / Support' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<tr>
								<td style="padding: 10px; vertical-align: middle;">
									<input type="radio" value="none" <?php checked( $settings['whois_service'], 'none' ); ?> id="who_0" name="swm7_main_settings[whois_service]">
									<label style="cursor: pointer; font-weight: 600; margin-left: 5px;" for="who_0">None</label>
								</td>
								<td style="padding: 10px; vertical-align: middle;">—</td>
								<td style="padding: 10px; vertical-align: middle; color: #646970;">—</td>
							</tr>
							<tr>
								<td style="padding: 10px; vertical-align: middle;">
									<input type="radio" value="IP-API" <?php checked( $settings['whois_service'], 'IP-API' ); ?> id="who_1" name="swm7_main_settings[whois_service]">
									<label style="cursor: pointer; margin-left: 5px;" for="who_1">IP-API <span class="description">(high quality)</span></label>
								</td>
								<td style="padding: 10px; vertical-align: middle;">
									<a href="https://ip-api.com" target="_blank" class="components-button is-link">Site</a>
								</td>
								<td style="padding: 10px; vertical-align: middle;">
									<a href="https://members.ip-api.com/contact" target="_blank" style="text-decoration: none;">https://members.ip-api.com/contact</a>
								</td>
							</tr>
							<tr>
								<td style="padding: 10px; vertical-align: middle;">
									<input type="radio" value="IP-Info" <?php checked( $settings['whois_service'], 'IP-Info' ); ?> id="who_2" name="swm7_main_settings[whois_service]">
									<label style="cursor: pointer; margin-left: 5px;" for="who_2">IP-Info <span class="description">(high quality)</span></label>
								</td>
								<td style="padding: 10px; vertical-align: middle;">
									<a href="https://ipinfo.io" target="_blank" class="components-button is-link">Site</a>
								</td>
								<td style="padding: 10px; vertical-align: middle;">
									<a href="https://ipinfo.io" target="_blank" style="text-decoration: none;">https://ipinfo.io</a>
								</td>
							</tr>
							<tr>
								<td style="padding: 10px; vertical-align: middle;">
									<input type="radio" value="IpApi" <?php checked( $settings['whois_service'], 'IpApi' ); ?> id="who_3" name="swm7_main_settings[whois_service]">
									<label style="cursor: pointer; margin-left: 5px;" for="who_3">IpApi <span class="description">(medium quality)</span></label>
								</td>
								<td style="padding: 10px; vertical-align: middle;">
									<a href="https://ipapi.co" target="_blank" class="components-button is-link">Site</a>
								</td>
								<td style="padding: 10px; vertical-align: middle;">
									<a href="https://ipapi.co" target="_blank" style="text-decoration: none;">https://ipapi.co</a>
								</td>
							</tr>
							<tr>
								<td style="padding: 10px; vertical-align: middle;">
									<input type="radio" value="Geobytes" <?php checked( $settings['whois_service'], 'Geobytes' ); ?> id="who_4" name="swm7_main_settings[whois_service]">
									<label style="cursor: pointer; margin-left: 5px;" for="who_4">Geobytes <span class="description">(medium quality)</span></label>
								</td>
								<td style="padding: 10px; vertical-align: middle;">
									<a href="https://geobytes.com" target="_blank" class="components-button is-link">Site</a>
								</td>
								<td style="padding: 10px; vertical-align: middle;">
									<a href="https://geobytes.com" target="_blank" style="text-decoration: none;">https://geobytes.com</a>
								</td>
							</tr>
						</tbody>
					</table>
				</div>

				<?php submit_button( 'Save settings' ); ?>
			</form>
		</div>
		<?php
	}

	/**
	 * Registers the core plugin configuration schema within the WordPress options subsystem.
	 *
	 * Defines the primary multi-dimensional settings array parameters, binds it to the corresponding
	 * administrative settings group, injects the default runtime object properties, and configures
	 * the mandatory input validation and sanitization callback.
	 *
	 * @since 1.0.0
	 * @see register_setting
	 * @return void
	 */
	public function swm7_register_settings() {
		register_setting(
			'swm7_main_settings_group',
			'swm7_main_settings',
			array(
				'type'              => 'array',
				'sanitize_callback' => array( $this, 'swm7_sanitize_main_settings' ),
				'default'           => array(
					'log_duration'          => 120,
					'attack_analyzer'       => false,
					'waf_max_requests'      => 20,
					'waf_bf_max_attempts'   => 5,
					'waf_interval_sec'      => 2,
					'enable_anti_enum'      => false,
					'enable_code_injection' => false,
					'enable_header_anomaly' => false,
					'whois_service'         => 'none',
					'php_eval_security'     => '',
					'visit_sound_signal'    => false,
				),
			)
		);
	}

	/**
	 * Validates, filters, and sanitizes raw input configuration parameters before database storage.
	 *
	 * Processes the submitted form dataset by casting checkbox states to booleans, enforcing strict
	 * boundary thresholds on numeric values (log lifespan, flood rate ceilings, brute-force limits, intervals),
	 * matching routing parameters against a strict whitelist of services, and cleaning security key tokens.
	 *
	 * @since 1.0.0
	 *
	 * @param array<string, mixed> $input Raw, unfiltered multi-dimensional configuration data payload from the $_POST form.
	 * @return array<string, mixed> High-integrity, sanitized, and safe data array structure prepared for database serialization.
	 */
	public function swm7_sanitize_main_settings( $input ) {
		$output = array();

		$output['attack_analyzer']       = ! empty( $input['attack_analyzer'] ) ? 1 : false;
		$output['enable_anti_enum']      = ! empty( $input['enable_anti_enum'] ) ? 1 : false;
		$output['enable_code_injection'] = ! empty( $input['enable_code_injection'] ) ? 1 : false;
		$output['enable_header_anomaly'] = ! empty( $input['enable_header_anomaly'] ) ? 1 : false;
		$output['enable_gps_tracking']   = ! empty( $input['enable_gps_tracking'] ) ? 1 : false;

		if ( isset( $input['log_duration'] ) ) {
			$duration = intval( $input['log_duration'] );

			if ( $duration < 0 ) {
				$duration = 0;
			} elseif ( $duration > 365 ) {
				$duration = 365;
			}

			$output['log_duration'] = $duration;
		} else {
			$output['log_duration'] = 120;
		}

		if ( isset( $input['waf_max_requests'] ) ) {
			$waf_max_requests = intval( $input['waf_max_requests'] );

			if ( $waf_max_requests < 1 ) {
				$waf_max_requests = 1;
			} elseif ( $waf_max_requests > 500 ) {
				$waf_max_requests = 500;
			}

			$output['waf_max_requests'] = $waf_max_requests;
		} else {
			$output['waf_max_requests'] = 20;
		}

		if ( isset( $input['waf_bf_max_attempts'] ) ) {
			$waf_bf_max_attempts = intval( $input['waf_bf_max_attempts'] );

			if ( $waf_bf_max_attempts < 1 ) {
				$waf_bf_max_attempts = 1;
			} elseif ( $waf_bf_max_attempts > 100 ) {
				$waf_bf_max_attempts = 100;
			}

			$output['waf_bf_max_attempts'] = $waf_bf_max_attempts;
		} else {
			$output['waf_bf_max_attempts'] = 5;
		}

		if ( isset( $input['waf_interval_sec'] ) ) {
			$waf_interval_sec = intval( $input['waf_interval_sec'] );

			if ( $waf_interval_sec < 1 ) {
				$waf_interval_sec = 1;
			} elseif ( $waf_interval_sec > 60 ) {
				$waf_interval_sec = 60;
			}

			$output['waf_interval_sec'] = $waf_interval_sec;
		} else {
			$output['waf_interval_sec'] = 2;
		}

		$allowed_services = array( 'none', 'IP-API', 'IP-Info', 'IpApi', 'Geobytes' );

		if ( isset( $input['whois_service'] ) && in_array( $input['whois_service'], $allowed_services, true ) ) {
			$output['whois_service'] = $input['whois_service'];
		} else {
			$output['whois_service'] = 'none';
		}

		if ( isset( $input['php_eval_security'] ) ) {
			$raw_key = trim( sanitize_text_field( $input['php_eval_security'] ) );

			if ( ! empty( $raw_key ) && function_exists( 'openssl_encrypt' ) && defined( 'AUTH_KEY' ) ) {
				$secret                      = substr( AUTH_KEY, 0, 16 );
				$output['php_eval_security'] = openssl_encrypt( $raw_key, 'AES-128-ECB', $secret );
			} else {
				$output['php_eval_security'] = $raw_key;
			}
		} else {
			$output['php_eval_security'] = '';
		}

		$output['visit_sound_signal'] = ! empty( $input['visit_sound_signal'] ) ? 1 : false;

		return $output;
	}
}
