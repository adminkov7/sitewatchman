<?php
/**
 * Description: Create cron table.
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
 * Processes asynchronous background AJAX endpoints to manage, delete, and recalculate scheduled system tasks.
 *
 * Enforces high-privilege administrative capability gates and verifies cryptographic anti-CSRF token matrices to authorize execution.
 * Intercepts explicit backend action payload commands from client-side scripts, triggers low-level deletion routines inside the
 * internal automation drivers when requested, compiles structural metrics on orphan hooks, plugins, and core events, and leverages
 * output buffer maps to assemble the freshly updated scheduler data grid before returning a unified success JSON package.
 *
 * @since 1.0.0
 * @see wp_send_json_error
 * @see wp_verify_nonce
 * @see sanitize_key
 * @see plugins_url
 * @see \sitewatchman\swm7\Swm7_Cron::swm7_create_cron_table()
 * @see esc_url
 * @see esc_html
 * @see esc_attr
 * @see wp_send_json_success
 *
 * @return void
 */
function swm7_manage_cron_tasks_ajax_handler() {

	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( 'Forbidden', 403 );
	}

	if ( ! isset( $_POST['swm7_nonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['swm7_nonce'] ) ), 'swm7_nonce' ) ) {
		wp_send_json_error( 'Nonce verification failed', 403 );
	}

	// We read the button action passed from swm.js.
	$cron_action = isset( $_POST['btn_action'] ) ? sanitize_key( wp_unslash( $_POST['btn_action'] ) ) : 'refresh';

	$img2 = plugins_url( '../images/screw_l.png', __FILE__ );
	$img3 = plugins_url( '../images/screw_r.png', __FILE__ );

	// We call the Cron class—it will handle the deletion itself (if it is 'delete') and recalculate the table.
	$swm7_cron  = new Swm7_Cron();
	$cron_table = $swm7_cron->swm7_create_cron_table( $cron_action );

	// We generate a text message about the operation result for the status bar.
	$status_msg = '✅ Cron job list has been successfully updated.';
	if ( 'delete' === $cron_action && isset( $_POST['swm7_cron_tasks'] ) ) {
		$status_msg = '✅ Selected cron jobs have been successfully removed from the DB.';
	} elseif ( 'delete' === $cron_action ) {
		$status_msg = '⚠️ No tasks selected for deletion.';
	}

	ob_start();
	?>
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
				$i     = 0;
				$items = array();
				if ( is_array( $cron_table ) || is_countable( $cron_table ) ) {
					foreach ( $cron_table as $item ) {
						++$i;
						$val = explode( '|', $item );

						// Protection against unfilled indices in a string array.
						$val[1] = isset( $val[1] ) ? $val[1] : '';
						$val[2] = isset( $val[2] ) ? $val[2] : '';
						$val[3] = isset( $val[3] ) ? $val[3] : '';
						$val[4] = isset( $val[4] ) ? $val[4] : '';
						$val[5] = isset( $val[5] ) ? $val[5] : '';
						?>
						<tr class="tr_cron">
							<td class="td_cron swm-col-id swm-padded-cell">
								<input type="checkbox" name="swm7_cron_tasks[<?php echo esc_attr( $val[0] ); ?>]" value="cron" > <?php echo esc_html( $i ); ?>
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
					$items = array(
						'Not found'   => $swm7_cron->orphan_count,
						'Plugin task' => $swm7_cron->plugin_count,
						'Themes task' => $swm7_cron->themes_count,
						'WP task'     => $swm7_cron->wp_count,
					);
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
	<?php
	$html_output = ob_get_clean();

	wp_send_json_success(
		array(
			'type'    => 'table',
			'items'   => $items,
			'message' => $status_msg,
			'html'    => $html_output,
		)
	);
}
