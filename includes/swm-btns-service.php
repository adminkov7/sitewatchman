<?php
/**
 * Description: Used to call plugin service functions.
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
 * Orchestrates the centralized modal interface routing and dispatching matrix for administration dashboard subsystems.
 *
 * Enforces strict capability validation checks against current operational user levels, interrogates and verifies
 * anti-CSRF token architectures, abstracts raw payload input processing streams, and routes execution hooks to specific
 * subsystem renderers including configuration file editors, task runners, analytical reporting wrappers, and developer shells.
 *
 * @since 1.0.0
 * @see current_user_can
 * @see wp_verify_nonce
 * @see wp_send_json_error
 * @see swm7_file_editor
 * @see swm7_wp_cron
 * @see swm7_stat
 * @see swm7_console
 * @see swm7_debug_log
 *
 * @return void
 */
function swm7_win_popup() {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	if ( ! isset( $_POST['swm7_nonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['swm7_nonce'] ) ), 'swm7_nonce' ) ) {
		wp_send_json_error( 'Bad Nonce Verification', 403 );
	}

	$_btns_service = isset( $_POST['btns_service'] ) ? sanitize_text_field( wp_unslash( $_POST['btns_service'] ) ) : '';

	switch ( $_btns_service ) {
		case 'index':
			$str_head = 'index.php';
			swm7_file_editor( $str_head );
			break;
		case 'robots':
			$str_head = 'robots.txt';
			swm7_file_editor( $str_head );
			break;
		case 'htaccess':
			$str_head = '.htaccess';
			swm7_file_editor( $str_head );
			break;
		case 'wp-config':
			$str_head = 'wp-config.php';
			swm7_file_editor( $str_head );
			break;
		case 'wp-cron':
			$str_head = 'wp-cron tasks';
			swm7_wp_cron( $str_head );
			break;
		case 'statistic':
			$str_head = 'statistic of visits';
			swm7_stat( $str_head );
			break;
		case 'console':
			$str_head = 'WordPress console';
			swm7_console( $str_head );
			break;
		case 'debug.log':
			$str_head = 'debug.log';
			swm7_debug_log( $str_head );
			break;
	}
}

/**
 * Renders the localized interactive spatial telemetry profiling modal for a designated visitor log entry.
 *
 * Verifies high-privilege workspace authorization caps, prepared and executes low-level micro-queries
 * against historical ledger schemas, extracts comma-delimited network header strings, normalizes
 * dual-tier positioning metadata mapping provider metrics alongside browser hardware coordinates,
 * and injects structural parameter hooks to deploy localized Leaflet mapping interfaces.
 *
 * @since 1.0.0
 * @see current_user_can
 * @see \wpdb::prepare()
 * @see \wpdb::get_row()
 * @see plugins_url
 * @see wp_strip_all_tags
 * @see wp_nonce_field
 *
 * @param int|string $id The unique primary storage key matching the current ledger entry record.
 * @return void
 */
function swm7_visit_details( $id ) {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	global $wpdb;

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	$visit = $wpdb->get_row(
		$wpdb->prepare( "SELECT * FROM {$wpdb->prefix}swm7_visitors WHERE id = %d", absint( $id ) ),
		ARRAY_A
	);

	if ( ! $visit ) {
		echo '<p style="padding:20px; color:red; font-family:monospace;">Visit record not found.</p>';
		return;
	}

	$str_head = 'Site visitor geolocation ID: ' . absint( $id );

	$img1 = plugins_url( '../images/screw.png', __FILE__ );
	$img2 = plugins_url( '../images/screw_l.png', __FILE__ );
	$img3 = plugins_url( '../images/screw_r.png', __FILE__ );

	$raw_ip   = isset( $visit['user_ip'] ) ? (string) $visit['user_ip'] : '';
	$ip_parts = explode( '<br>', $raw_ip );

	$geo_description = isset( $ip_parts ) ? trim( wp_strip_all_tags( implode( ', ', array_slice( $ip_parts, 1 ) ) ) ) : '';

	$p_lat = ! empty( $visit['provider_lat'] ) ? floatval( $visit['provider_lat'] ) : 0;
	$p_lon = ! empty( $visit['provider_lon'] ) ? floatval( $visit['provider_lon'] ) : 0;
	$u_lat = ! empty( $visit['user_lat'] ) ? floatval( $visit['user_lat'] ) : 0;
	$u_lon = ! empty( $visit['user_lon'] ) ? floatval( $visit['user_lon'] ) : 0;
	?>
	<div class="win-popup">
		<label class="btn"></label>
		<input type="checkbox" class="swm-popup-toggle" checked>
		<div class="popup-content">
			<div class="popup-header">
				<h2><?php echo esc_html( $str_head ); ?></h2>
				<img src="<?php echo esc_url( $img1 ); ?>" class="swm-img-screw-main" alt="Screw Decor">
				<span class="btn-close" title="close"></span>
			</div>

			<form id="popup_win_file_editor" method="POST">
				<div class="popup-body">
					<div class="swm-textarea-container">
						<img src="<?php echo esc_url( $img2 ); ?>" class="swm-img-screw-tl" alt="Screw Top Left">
						<img src="<?php echo esc_url( $img3 ); ?>" class="swm-img-screw-bl" alt="Screw Bottom Left">
						<img src="<?php echo esc_url( $img3 ); ?>" class="swm-img-screw-tr" alt="Screw Top Right">
						<img src="<?php echo esc_url( $img2 ); ?>" class="swm-img-screw-br" alt="Screw Bottom Right">

						<!-- Контейнер карты -->
						<div id="swm-map"
							style="flex: 2; height: 260px; border: 1px solid #ccd0d4; border-radius: 4px; background: #f0f0f0; z-index: 1;margin-top: 16px;"
							data-plat="<?php echo esc_attr( $p_lat ); ?>"
							data-plon="<?php echo esc_attr( $p_lon ); ?>"
							data-ulat="<?php echo esc_attr( $u_lat ); ?>"
							data-ulon="<?php echo esc_attr( $u_lon ); ?>">
						</div>
					</div>
				</div>
				<div class="popup-footer" style="flex-direction: column;font-size: 12px; line-height: 1.0;">

					<div class="swm-footer-path">
						<?php echo esc_html( 'Geolocation: ' . ( $geo_description ? $geo_description : 'Unknown Area' ) ); ?>
					</div>

					<div class="swm-footer-provider">
						<span>🌐 Provider (GeoIP):</span>
						<?php if ( $p_lat && $p_lon ) : ?>
							<span style="color: #2271b1;"><?php echo esc_html( $p_lat . ', ' . $p_lon ); ?></span>
						<?php else : ?>
							<span style="font-style:italic;">No data</span>
						<?php endif; ?>
					</div>

					<div class="swm-footer-visitor">
						<span>📍 Visitor (GPS):</span>
						<?php if ( $u_lat && $u_lon ) : ?>
							<span style="color: #2271b1;"><?php echo esc_html( $u_lat . ', ' . $u_lon ); ?></span>
						<?php else : ?>
							<span style="font-style:italic;">Not allowed / Desktop</span>
						<?php endif; ?>
					</div>
				</div>
				<?php wp_nonce_field( 'swm7_nonce', 'swm7_nonce' ); ?>
			</form>
		</div>
	</div>
	<?php
}

/**
 * Renders the localized interactive block management interface and technical header telemetry log for a specific visitor.
 *
 * Verifies strict administrative privilege caps, checks the high-performance memory cache layer to bypass redundant database query overhead,
 * maps detailed connection signatures from the persistent storage tables, decodes structured JSON serialization blocks containing
 * historical ban metrics, and outputs the administrative markup including a dedicated configuration layout for fine-tuning blocking metadata.
 *
 * @since 1.0.0
 * @see current_user_can
 * @see wp_cache_get
 * @see wp_cache_set
 * @see \wpdb::prepare()
 * @see \wpdb::get_row()
 * @see json_decode
 * @see plugin_dir_url
 * @see wp_nonce_field
 *
 * @param int|string $id The unique primary structural storage key identifier matching the target visitor log entry.
 * @return void
 */
function swm7_black_list( $id ) {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	global $wpdb;

	// 1. We retrieve previously stored lockout data and visitor information from the database.
	$table_name = $wpdb->prefix . 'swm7_visitors';

	$cache_key   = 'swm7_visitor_info_' . $id;
	$cache_group = 'swm7_visitors';

	$row = wp_cache_get( $cache_key, $cache_group );

	if ( false === $row ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$row = $wpdb->get_row(
			$wpdb->prepare(
				'SELECT black_list, user_ip_info FROM %i WHERE id = %d',
				$table_name,
				$id
			),
			ARRAY_A
		);

		wp_cache_set( $cache_key, $row, $cache_group, MINUTE_IN_SECONDS );
	}

	$ban_start_date = '';
	$ban_end_date   = '';
	$ban_message    = '';

	// If the `user_ip_info` field in the database turns out to be empty, we will display a standard placeholder.
	$ip_info_text = ! empty( $row['user_ip_info'] ) ? $row['user_ip_info'] : '---Apache request headers---';

	if ( ! empty( $row['black_list'] ) ) {
		$blacklist_data = json_decode( $row['black_list'], true );
		if ( is_array( $blacklist_data ) ) {
			$ban_start_date = $blacklist_data['ban_start_date'] ?? '';
			$ban_end_date   = $blacklist_data['ban_end_date'] ?? '';
			$ban_message    = $blacklist_data['ban_message'] ?? '';
		}
	}

	$str_head = 'Blacklist id: ' . $id;
	$str_body = '';

	$plugin_base_url = plugin_dir_url( __FILE__ );
	$img1            = $plugin_base_url . '../images/screw.png';
	$img2            = $plugin_base_url . '../images/screw_l.png';
	$img3            = $plugin_base_url . '../images/screw_r.png';
	?>
	<div id="blacklist" class="win-popup">
		<label class="btn"></label>
		<input type="checkbox" class="swm-popup-toggle" checked>
		<div class="popup-content">
			<div class="popup-header">
				<h2><?php echo esc_html( $str_head ); ?></h2>
				<img src="<?php echo esc_url( $img1 ); ?>" class="swm-img-screw-main">
				<span class="btn-close" style="top: 13px;" title="close"></span>
			</div>

			<div class="popup-body">
				<div class="swm-textarea-container">
					<img src="<?php echo esc_url( $img2 ); ?>" class="swm-img-screw-tl">
					<img src="<?php echo esc_url( $img3 ); ?>" class="swm-img-screw-bl">
					<img src="<?php echo esc_url( $img3 ); ?>" class="swm-img-screw-tr">
					<img src="<?php echo esc_url( $img2 ); ?>" class="swm-img-screw-br">

					<?php echo esc_textarea( $str_body ); ?>

					<form id="popup_win_blacklist" method="POST">
						<div name="content" class="swm-blacklist-popup">
							<div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px 20px; align-items: center; width: 100%;">

								<!-- Ряд 1 -->
								<label for="ban_start_date">Ban start date</label>
								<input id="ban_start_date" name="ban_start_date" type="date" required="" value="<?php echo esc_attr( $ban_start_date ); ?>">

								<!-- Ряд 2 -->
								<label for="ban_end_date">Ban end date</label>
								<input id="ban_end_date" name="ban_end_date" type="date" required="" value="<?php echo esc_attr( $ban_end_date ); ?>">

								<!-- Ряд 3 -->
								<label for="ip_info" style="align-self: start; pt-2">IP info</label>
								<textarea readonly id="ip_info" name="ip_info" rows="6" style="height: 120px; width: 100%; box-shadow: none; font-family: monospace; font-size: 11px; line-height: 1.4; white-space: pre;"><?php echo esc_textarea( $ip_info_text ); ?></textarea>

								<!-- Ряд 4 -->
								<label for="ban_message">Ban message</label>
								<input id="ban_message" name="ban_message" type="text" placeholder="Ban message" required="" value="<?php echo esc_attr( $ban_message ); ?>">

							</div>
						</div>
						<div class="popup-footer" style="margin:12px 0 0 0;">
							<input type="button" class="button-primary swm-btn-save" name="blacklist" value="Save" onclick="swm7_blacklist(this.form, <?php echo esc_attr( $id ); ?>)">
							<span id="msg_blacklist" class="swm-footer-path">
							Message: <br><strong>⚠️ Security Note:</strong> Disable Attack Analyzer before editing system files.
						</span>
						</div>
						<?php wp_nonce_field( 'swm7_nonce', 'swm7_nonce' ); ?>
					</form>
				</div>
			</div>
		</div>
	</div>
	<?php
}

/**
 * Renders the localized administrative system file configuration text editor interface wrapper.
 *
 * Restricts invocation vectors to authorized high-privilege sessions, implements strict cryptographic anti-CSRF nonce verification matrices,
 * binds the centralized WordPress filesystem abstraction framework, verifies underlying file path targets exist on the infrastructure layout,
 * safely extracts raw file code buffers, and outputs the structural layout grid for handling low-level file mutations.
 *
 * @since 1.0.0
 * @see current_user_can
 * @see wp_verify_nonce
 * @see wp_die
 * @see WP_Filesystem
 * @see get_home_path
 * @see \WP_Filesystem_Base::exists()
 * @see \WP_Filesystem_Base::get_contents()
 * @see wp_nonce_field
 *
 * @param string $str_head The canonical filename identifier target mapping system configuration files.
 * @return void
 */
function swm7_file_editor( $str_head ) {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	if ( ! isset( $_POST['swm7_nonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['swm7_nonce'] ) ), 'swm7_nonce' ) ) {
		wp_die( 'Security check failed.' );
	}

	$_btns_service = isset( $_POST['btns_service'] ) ? sanitize_key( wp_unslash( $_POST['btns_service'] ) ) : 'swm7_save_btn';

	// Load the WordPress Filesystem API if it hasn't been loaded yet.
	require_once ABSPATH . 'wp-admin/includes/file.php';

	if ( ! WP_Filesystem() ) {
		return;
	}

	global $wp_filesystem;

	$img1 = plugins_url( '../images/screw.png', __FILE__ );
	$img2 = plugins_url( '../images/screw_l.png', __FILE__ );
	$img3 = plugins_url( '../images/screw_r.png', __FILE__ );

	$home_path = get_home_path();
	$filename  = $home_path . $str_head;

	if ( ! $wp_filesystem->exists( $filename ) ) {
		$str_body = 'File not found: ' . esc_html( $filename );
	} else {
		$str_body = $wp_filesystem->get_contents( $filename );
	}
	?>
	<div class="win-popup">
		<label class="btn"></label>
		<input type="checkbox" class="swm-popup-toggle" checked>
		<div class="popup-content">
			<div class="popup-header">
				<h2><?php echo esc_html( $str_head ); ?></h2>
				<img src="<?php echo esc_url( $img1 ); ?>" class="swm-img-screw-main" alt="Screw Decor">
				<span class="btn-close" title="close"></span>
			</div>

			<form id="popup_win_file_editor" method="POST">
				<div class="popup-body">
					<div class="swm-textarea-container">
						<img src="<?php echo esc_url( $img2 ); ?>" class="swm-img-screw-tl" alt="Screw Top Left">
						<img src="<?php echo esc_url( $img3 ); ?>" class="swm-img-screw-bl" alt="Screw Bottom Left">
						<img src="<?php echo esc_url( $img3 ); ?>" class="swm-img-screw-tr" alt="Screw Top Right">
						<img src="<?php echo esc_url( $img2 ); ?>" class="swm-img-screw-br" alt="Screw Bottom Right">

						<textarea name="content" class="swm-content-popup"><?php echo esc_textarea( $str_body ); ?></textarea>
					</div>
				</div>
				<div class="popup-footer">
					<input type="submit" class="button-primary swm-btn-save" name="<?php echo esc_attr( $_btns_service ); ?>" value="Save">
					<span class="swm-footer-path">
					<?php
					echo( 'Path: ' . esc_html( $home_path ) . '<br><strong>⚠️ Security Note:</strong> Disable Attack Analyzer before editing system files.' );
					?>
					</span>
				</div>
				<?php wp_nonce_field( 'swm7_nonce', 'swm7_nonce' ); ?>
			</form>
		</div>
	</div>
	<?php
}

/**
 * Renders the interactive background automated task scheduling control interface.
 *
 * Mandates strict workspace capabilities checking and executes explicit anti-CSRF token verification metrics.
 * Instantiates dedicated low-level automation tracking drivers, queries the active environment metadata to compile
 * localized scheduling grids, categorizes orphaned hooks versus native system configurations, and outputs
 * the administrative control panel for task removal operations.
 *
 * @since 1.0.0
 * @see current_user_can
 * @see wp_verify_nonce
 * @see wp_die
 * @see plugins_url
 * @see \sitewatchman\swm7\Swm7_Cron::swm7_create_cron_table()
 * @see wp_nonce_field
 *
 * @param string $str_head The descriptive text header served inside the rendering modal view layout.
 * @return void
 */
function swm7_wp_cron( $str_head ) {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	if ( ! isset( $_POST['swm7_nonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['swm7_nonce'] ) ), 'swm7_nonce' ) ) {
		wp_die( 'Security check failed.', '', array( 'response' => 403 ) );
	}

	$img1 = plugins_url( '../images/screw.png', __FILE__ );
	$img2 = plugins_url( '../images/screw_l.png', __FILE__ );
	$img3 = plugins_url( '../images/screw_r.png', __FILE__ );

	$swm7_cron  = new Swm7_Cron();
	$cron_table = $swm7_cron->swm7_create_cron_table();
	?>
	<div class="win-popup">
		<label class="btn"></label>
		<input type="checkbox" class="swm-popup-toggle" checked>
		<div class="popup-content">
			<div class="popup-header">
				<h2><?php echo esc_html( $str_head ); ?></h2>
				<img src="<?php echo esc_url( $img1 ); ?>" class="swm-img-screw-main" alt="Screw Decor">
				<span class="btn-close" title="close"></span>
			</div>
			<form id="popup_win_cron" method="POST">

				<!-- Target AJAX container (swm.js will mount the server response here) -->
				<div id="swm-cron-dynamic-container">
					<div class="popup-body">
						<div class="swm-cron-container">
							<img src="<?php echo esc_url( $img2 ); ?>" class="swm-img-screw-tl" alt="Screw Top Left">
							<img src="<?php echo esc_url( $img3 ); ?>" class="swm-img-screw-bl" alt="Screw Bottom Left">
							<img src="<?php echo esc_url( $img3 ); ?>" class="swm-img-screw-tr" alt="Screw Top Right">
							<img src="<?php echo esc_url( $img2 ); ?>" class="swm-img-screw-br" alt="Screw Bottom Right">

							<ul class="tasks-summary">
								<li class="task-orphan"><?php echo esc_html( 'Not found' ) . ' : ' . esc_html( $swm7_cron->orphan_count ); ?></li>
								<li class="task-plugin"><?php echo esc_html( 'Plugin task' ) . ' : ' . esc_html( $swm7_cron->plugin_count ); ?></li>
								<li class="task-theme"><?php echo esc_html( 'Themes task' ) . ' : ' . esc_html( $swm7_cron->themes_count ); ?></li>
								<li class="task-wp"><?php echo esc_html( 'WP task' ) . ' : ' . esc_html( $swm7_cron->wp_count ); ?></li>
							</ul>

							<table class="table_cron">
								<thead class="thead_cron">
									<tr class="tr_cron">
										<th class="th_cron swm-col-id">id</th>
										<th class="th_cron swm-col-name"><?php echo esc_html( 'Task name' ); ?></th>
										<th class="th_cron swm-col-recurrence"><?php echo esc_html( 'Recurrence' ); ?></th>
										<th class="th_cron swm-col-next"><?php echo esc_html( 'Next run' ); ?></th>
										<th class="th_cron swm-col-source"><?php echo esc_html( 'Source task' ); ?></th>
									</tr>
								</thead>
								<tbody class="tbody_cron">
								<?php
								$i = 0;
								if ( is_array( $cron_table ) || is_countable( $cron_table ) ) {
									foreach ( $cron_table as $item ) {
										++$i;
										$val = explode( '|', $item );
										?>
										<tr class="tr_cron">
											<td class="td_cron swm-col-id swm-padded-cell">
												<input type="checkbox" name="<?php echo esc_attr( $val[0] ); ?>" value="cron<?php echo esc_attr( $i ); ?>" > <?php echo esc_html( $i ); ?>
											</td>
											<td class="td_cron swm-col-name"><?php echo esc_html( $val[0] ); ?></td>
											<td class="td_cron swm-col-recurrence"><?php echo esc_html( $val[1] ); ?></td>
											<td class="td_cron swm-col-next"><?php echo esc_html( $val[2] ); ?></td>
											<td class="td_cron swm-col-source" title="<?php echo esc_attr( $val[3] ); ?>" >
											<?php
											switch ( $val[5] ) {
												case 'step1':
												case 'step2':
													echo '<span class="swm-step-brown">' . esc_html( $val[4] ) . '</span>';
													break;
												case 'step3':
													echo '<span class="swm-step-green">' . esc_html( $val[4] ) . '</span>';
													break;
												case 'step4':
													echo '<span class="swm-step-blue">' . esc_html( $val[4] ) . '</span>';
													break;
												case 'step5':
													echo '<span class="swm-step-red">' . esc_html( $val[4] ) . '</span>';
													break;
												default:
													echo esc_html( $val[4] );
													break;
											}
											?>
											</td>
										</tr>
										<?php
									}
								}
								?>
								</tbody>
								<tfoot class="tfoot_cron">
									<tr class="tr_cron">
										<th class="th_cron swm-col-id">id</th>
										<th class="th_cron swm-col-name"><?php echo esc_html( 'Task name' ); ?></th>
										<th class="th_cron swm-col-recurrence"><?php echo esc_html( 'Recurrence' ); ?></th>
										<th class="th_cron swm-col-next"><?php echo esc_html( 'Next run' ); ?></th>
										<th class="th_cron swm-col-source"><?php echo esc_html( 'Source task' ); ?></th>
									</tr>
								</tfoot>
							</table>
						</div>
					</div>
				</div>

				<div class="popup-footer">
					<button type="button" class="button-primary" data-action="delete">Delete</button>
					<button type="button" class="button-primary" data-action="refresh">Refresh</button>
					<span class="spinner"></span>
					<span id="cron-cmd-msg"><?php echo ( ' Note: Click button "Refresh" and hover the cursor over the "Source Task" cell<br><strong>⚠️ Security Note:</strong> Disable Attack Analyzer before editing system files.' ); ?></span>
				</div>
				<?php wp_nonce_field( 'swm7_nonce', 'swm7_nonce' ); ?>
			</form>
		</div>
	</div>
	<?php
}

/**
 * Renders the multi-dimensional analytical reporting dashboard for aggregated website visit telemetry.
 *
 * Enforces strict administrative privilege verification and anti-CSRF nonce validation layers.
 * Resolves traffic classification filters to execute targeted structural micro-queries, extracts
 * multi-tier telemetry parameters cross-referenced by international country codes and monthly columns,
 * maps aggregate volumetric traffic sums, and injects interactive components to support toggleable
 * structural datagrid views and dynamic Chart.js canvas rendering.
 *
 * @since 1.0.0
 * @see current_user_can
 * @see wp_verify_nonce
 * @see wp_send_json_error
 * @see \sitewatchman\swm7\Swm7_Visitors::swm7_make_where_query()
 * @see \sitewatchman\swm7\Swm7_Visitors::swm7_get()
 * @see swm7_create_table_stat
 * @see wp_nonce_field
 *
 * @param string $str_head The descriptive textual header payload served inside the pop-up modal view layout.
 * @return void
 */
function swm7_stat( $str_head ) {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	if ( ! isset( $_POST['swm7_nonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['swm7_nonce'] ) ), 'swm7_nonce' ) ) {
		wp_send_json_error( 'Bad Nonce Verification', 403 );
	}

	$posted_graph_type = isset( $_POST['graph_type'] ) ? sanitize_text_field( wp_unslash( $_POST['graph_type'] ) ) : '';
	$_graph_type       = ! empty( $posted_graph_type ) ? $posted_graph_type : 'browser';

	$img1 = plugins_url( '../images/screw.png', __FILE__ );
	$img2 = plugins_url( '../images/screw_l.png', __FILE__ );
	$img3 = plugins_url( '../images/screw_r.png', __FILE__ );

	$where_level1 = swm7_Visitors::swm7_make_where_query();

	$records_table_stat = swm7_create_table_stat( $where_level1, 'visits' );

	// Initial counter values when the popup is first opened.
	$all_total       = swm7_Visitors::swm7_get( 'allTotal' );
	$visits_total    = swm7_Visitors::swm7_get( 'visitsTotal' );
	$success_total   = swm7_Visitors::swm7_get( 'successTotal' );
	$failed_total    = swm7_Visitors::swm7_get( 'failedTotal' );
	$robots_total    = swm7_Visitors::swm7_get( 'robotsTotal' );
	$blacklist_total = swm7_Visitors::swm7_get( 'blacklistTotal' );

	// An array of month keys for correct mapping against SQL results.
	$months = array( 'jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec' );
	?>
	<div class="win-popup">
		<input type="checkbox" class="swm-popup-toggle" checked>
		<div class="popup-content">
			<img src="<?php echo esc_url( $img2 ); ?>" class="stat-img-screw-tl" alt="Screw Top Left">
			<img src="<?php echo esc_url( $img3 ); ?>" class="stat-img-screw-bl" alt="Screw Bottom Left">
			<img src="<?php echo esc_url( $img3 ); ?>" class="stat-img-screw-tr" alt="Screw Top Right">
			<img src="<?php echo esc_url( $img2 ); ?>" class="stat-img-screw-br" alt="Screw Bottom Right">

			<div class="popup-header">
				<h2><?php echo esc_html( $str_head ); ?></h2>
				<img src="<?php echo esc_url( $img1 ); ?>" class="swm-img-screw-main" alt="Screw Decor">
				<label class="btn-close" title="close" for="win-popup"></label>
			</div>

			<form id="popup_win_stat">

				<!-- Top filter (Query categories) -->
				<div class="swm-stat-radios">
					<input class="radio swm-stat-radio-btn swm-stat-trigger" type="radio" id="swm7_filter_visits" name="radio_stat" value="visits" checked />
					<label for="swm7_filter_visits" class="swm-label-stat">
						Visits All (<span id="cnt_allTotal"><?php echo esc_html( $all_total ); ?></span>)
					</label>

					<input class="radio swm-stat-radio-btn swm-stat-trigger" type="radio" id="swm7_filter_unlogged" name="radio_stat" value="unlogged"/>
					<label for="swm7_filter_unlogged" class="swm-label-stat">
						Unlogged (<span id="cnt_visitsTotal"><?php echo esc_html( $visits_total ); ?></span>)
					</label>

					<input class="radio swm-stat-radio-btn swm-stat-trigger" type="radio" id="swm7_filter_success" name="radio_stat" value="success"/>
					<label for="swm7_filter_success" class="swm-label-stat">
						Success (<span id="cnt_successTotal"><?php echo esc_html( $success_total ); ?></span>)
					</label>

					<input class="radio swm-stat-radio-btn swm-stat-trigger" type="radio" id="swm7_filter_failed" name="radio_stat" value="failed"/>
					<label for="swm7_filter_failed" class="swm-label-stat">
						Failed (<span id="cnt_failedTotal"><?php echo esc_html( $failed_total ); ?></span>)
					</label>

					<input class="radio swm-stat-radio-btn swm-stat-trigger" type="radio" id="swm7_filter_robots" name="radio_stat" value="robot"/>
					<label for="swm7_filter_robots" class="swm-label-stat">
						Robots (<span id="cnt_robotsTotal"><?php echo esc_html( $robots_total ); ?></span>)
					</label>

					<input class="radio swm-stat-radio-btn swm-stat-trigger" type="radio" id="swm7_filter_blacklist" name="radio_stat" value="black_list"/>
					<label for="swm7_filter_blacklist" class="swm-label-stat">
						Black List (<span id="cnt_blacklistTotal"><?php echo esc_html( $blacklist_total ); ?></span>)
					</label>
				</div>

				<!-- Main workspace for data output -->
				<div class="swm-stat-workarea">
					<div class="swm-stat-scroller" id="swm-stat-dynamic-container">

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
										<!-- Display the two-digit country code. -->
										<td class="stat_td swm-stat-td-wide" style="font-weight: bold;">
											<?php echo esc_html( $record['tbl_country'] ); ?>
										</td>

										<!-- We display 12 month columns. -->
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

					</div>

					<!-- Специальный контейнер под новый Chart.js (скрыт при инициализации) -->
					<div id="swm-graph-container" style="display: none; width: 100%; height: 235px; padding: 10px; box-sizing: border-box; position: relative;">
						<canvas id="swm7_chart_canvas"></canvas>
					</div>
				</div>

				<!-- Bottom panel: Display toggles (ВОЗВРАЩЕНЫ ОРИГИНАЛЬНЫЕ РАДИО-КНОПКИ ТАБЛ/ГРАФ) -->
				<div class="popup-footer" style="justify-content: space-between;">
					<div class="swm-view-type-selector" style="display: inline-block; float: left;">
						<input class="radio swm-stat-trigger" type="radio" id="swm7_view_table" name="view_format" value="table" checked />
						<label for="swm7_view_table" class="swm-label-stat" style="margin-right: 15px;">Table</label>

						<input class="radio swm-stat-trigger" type="radio" id="swm7_view_graph" name="view_format" value="graph" />
						<label for="swm7_view_graph" class="swm-label-stat">Graph</label>
					</div>

					<!-- Selection of graph cross-sections -->
					<select class="alignright actions swm-stat-trigger" id="graph_type" name="graph_type">
						<option value="browser" <?php selected( 'browser', $_graph_type ); ?>><?php echo esc_html( 'browser' ); ?></option>
						<option value="device" <?php selected( 'device', $_graph_type ); ?>><?php echo esc_html( 'device' ); ?></option>
						<option value="platform" <?php selected( 'platform', $_graph_type ); ?>><?php echo esc_html( 'platform' ); ?></option>
					</select>
				</div>
				<?php wp_nonce_field( 'swm7_nonce', 'swm7_nonce' ); ?>
			</form>
		</div>
	</div>
	<?php
}

/**
 * Renders the sandboxed interactive shell environment for isolated PHP and WordPress code execution.
 *
 * Mandates explicit administrative access screening and anti-CSRF token verification matrices.
 * Evaluates core settings schemas to extract the plaintext security token, initializes low-level
 * PHP session states to track operational credentials, intercepts unauthorized execution vectors
 * if keys are missing, and provisions the secure lockscreen interface or the shell workspace container.
 *
 * @since 1.0.0
 * @see current_user_can
 * @see wp_verify_nonce
 * @see wp_die
 * @see get_option
 * @see plugins_url
 * @see wp_nonce_field
 *
 * @param string $str_head The structural title string displayed in the administrative modal window.
 * @return void
 */
function swm7_console( $str_head ) {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	if ( ! isset( $_POST['swm7_nonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['swm7_nonce'] ) ), 'swm7_nonce' ) ) {
		wp_die( 'Security check failed.', '', array( 'response' => 403 ) );
	}

	$settings   = get_option( 'swm7_main_settings' );
	$secret_key = isset( $settings['php_eval_security'] ) ? trim( $settings['php_eval_security'] ) : '';

	// Initialize a session to check authorization in the console.
	if ( session_status() === PHP_SESSION_NONE ) {
		session_start();
	}
	$is_session_verified = isset( $_SESSION['swm7_console_verified'] ) && true === $_SESSION['swm7_console_verified'];

	$img1 = plugins_url( '../images/screw.png', __FILE__ );
	$img2 = plugins_url( '../images/screw_l.png', __FILE__ );
	$img3 = plugins_url( '../images/screw_r.png', __FILE__ );

	$logo_img = plugins_url( '../images/swm7_logo.png', __FILE__ );
	?>
	<div class="win-popup">
		<label class="btn"></label>
		<input type="checkbox" class="swm-popup-toggle" checked>
		<div class="popup-content">
			<div class="popup-header">
				<h2><?php echo esc_html( $str_head ); ?></h2>
				<img src="<?php echo esc_url( $img1 ); ?>" class="swm-img-screw-main" alt="Screw Decor">
				<span class="btn-close" title="close"></span>
			</div>
			<form id="popup_win_console" method="POST">
				<div class="popup-body">
					<img src="<?php echo esc_url( $img2 ); ?>" class="console-img-screw-tl" alt="Screw Decor">
					<img src="<?php echo esc_url( $img3 ); ?>" class="console-img-screw-bl" alt="Screw Decor">
					<img src="<?php echo esc_url( $img3 ); ?>" class="console-img-screw-tr" alt="Screw Decor">
					<img src="<?php echo esc_url( $img2 ); ?>" class="console-img-screw-br" alt="Screw Decor">

					<?php if ( empty( $secret_key ) ) : ?>
						<!-- SCENARIO 1: The admin deleted the secret key in the plugin settings. -->
						<div class="swm-console-lock-screen" style="padding: 30px 20px; text-align: center; font-size: 16px; box-sizing: border-box; width: 100%;">

							<img src="<?php echo esc_url( $logo_img ); ?>" style="width: 80px !important; height: 80px !important; display: inline-block; margin-bottom: 20px;" alt="SiteWatchman Logo">

							<p style="line-height: 1.6; margin: 0 0 15px 0; color: black; font-size: 16px; font-weight: bold;">
								To protect your website from unauthorized PHP code execution, please save a unique security key in the plugin settings.
							</p>

							<p style="margin: 0; line-height: 1.6; color: green; font-size: 16px; font-weight: 600;">
								Please go to <strong>SiteWatchman -> Settings</strong>, specify your secret key in the "PHP Eval Security" field, and save changes.
							</p>
						</div>
					<?php else : ?>
						<!-- SCENARIO 2: The key exists -->

						<!-- Sub-screen A: Password prompt (hidden after successful entry) -->
						<div id="swm-console-auth-screen" style="<?php echo $is_session_verified ? 'display: none;' : 'display: block;'; ?> padding: 25px 20px; text-align: center;">

							<img src="<?php echo esc_url( $logo_img ); ?>" style="width: 60px !important; height: 60px !important; display: inline-block; margin-bottom: 15px;" alt="SiteWatchman Logo">

							<p style="margin: 0 0 15px 0; font-size: 16px; color: black;">
								<?php echo esc_html( 'Enter the console secret key to activate the session:' ); ?>
							</p>

							<input type="password" id="swm7_console_pass_input" style="width: 80%; max-width: 260px; font-family: monospace; text-align: center; margin-bottom: 15px; padding: 6px;" autocomplete="off"><br>
							<button type="button" id="swm7_console_activate_btn" class="button button-primary" style="min-height: 32px; font-size: 14px; font-weight: 600; padding: 0 20px;">
								<?php echo esc_html( 'Activate session' ); ?>
							</button>

							<div id="swm-auth-error-msg" style="color: #dc3232; margin-top: 15px; font-size: 16px; font-weight: bold;"></div>
						</div>

						<!-- Sub-screen B: Standard console working container -->
						<div id="swm7_console_area" class="swm-console-container" style="<?php echo $is_session_verified ? 'display: block;' : 'display: none;'; ?>">
							<div id="swm7_console"></div>
						</div>
					<?php endif; ?>

				</div>
				<div class="popup-footer swm-console-footer">
					<label id="swm-console-footer-tip" style="width: 100%; font-size: 16px; text-align: center; color: black;font-weight: normal;"><?php echo $is_session_verified ? esc_html( 'Use: "?" for help menu' ) : esc_html( 'Console Protected' ); ?></label>
				</div>
				<?php wp_nonce_field( 'swm7_nonce', 'swm7_nonce' ); ?>
			</form>
		</div>
	</div>
	<?php
}

/**
 * Renders the administrative system diagnostic log interface and error entries tracking view container.
 *
 * Restricts data access to verified high-privilege administrative sessions, implements core anti-CSRF token
 * validation matrices, binds the central filesystem framework abstraction layers to handle secure text stream reading,
 * automatically injects environment-specific recovery guidance text if the system error script is absent,
 * and outputs the raw data buffer stream within a dedicated cleanup console view.
 *
 * @since 1.0.0
 * @see current_user_can
 * @see wp_verify_nonce
 * @see wp_die
 * @see WP_Filesystem
 * @see plugins_url
 * @see \WP_Filesystem_Base::exists()
 * @see \WP_Filesystem_Base::get_contents()
 * @see wp_nonce_field
 *
 * @param string $str_head The operational structural string title mapping the diagnostic trace log filename.
 * @return void
 */
function swm7_debug_log( $str_head ) {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	if ( ! isset( $_POST['swm7_nonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['swm7_nonce'] ) ), 'swm7_nonce' ) ) {
		wp_die( 'Security check failed.' );
	}

	$_btns_service = isset( $_POST['btns_service'] ) ? sanitize_key( wp_unslash( $_POST['btns_service'] ) ) : 'swm7_save_btn';

	require_once ABSPATH . 'wp-admin/includes/file.php';

	if ( ! WP_Filesystem() ) {
		return;
	}

	global $wp_filesystem;

	$img1 = plugins_url( '../images/screw.png', __FILE__ );
	$img2 = plugins_url( '../images/screw_l.png', __FILE__ );
	$img3 = plugins_url( '../images/screw_r.png', __FILE__ );

	$filename = WP_CONTENT_DIR . '/debug.log';

	if ( ! $wp_filesystem->exists( $filename ) ) {
		$str_body = 'File not found: ' . $filename . "\nTo create debug.log - you need to select the item in the plugin settings: 7.WP_DEBUG.\nThe debug.log file will appear automatically if there are PHP errors in WP.";
	} else {
		$str_body = $wp_filesystem->get_contents( $filename );
	}
	?>
	<div class="win-popup">
		<label class="btn"></label>
		<input type="checkbox" class="swm-popup-toggle" checked>
		<div class="popup-content">
			<div class="popup-header">
				<h2><?php echo esc_html( 'WordPress ' . $str_head ); ?></h2>
				<img src="<?php echo esc_url( $img1 ); ?>" class="swm-img-screw-main" alt="Screw Decor">
				<span class="btn-close" title="close"></span>
			</div>
			<form id="popup_win_debug_log" method="POST">
				<div class="popup-body">
					<div class="swm-textarea-container">
						<img src="<?php echo esc_url( $img2 ); ?>" class="swm-img-screw-tl" alt="Screw Top Left">
						<img src="<?php echo esc_url( $img3 ); ?>" class="swm-img-screw-bl" alt="Screw Bottom Left">
						<img src="<?php echo esc_url( $img3 ); ?>" class="swm-img-screw-tr" alt="Screw Top Right">
						<img src="<?php echo esc_url( $img2 ); ?>" class="swm-img-screw-br" alt="Screw Bottom Right">

						<textarea name="content" style="margin-left: 20px;"><?php echo esc_textarea( $str_body ); ?></textarea>
					</div>
				</div>
				<div class="popup-footer">
					<input type="submit" class="button-primary swm-btn-clear" name="<?php echo esc_attr( $_btns_service ); ?>" value="Clear">
					<span class="swm-footer-path">
						<?php
						echo esc_html( 'Path: ' . $filename ) . '<br><strong>⚠️ Security Note:</strong> Disable Attack Analyzer before editing system files.';
						?>
					</span>
				</div>
				<?php wp_nonce_field( 'swm7_nonce', 'swm7_nonce' ); ?>
			</form>
		</div>
	</div>
	<?php
}
