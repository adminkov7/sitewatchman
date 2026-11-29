/**
 * Description: Used to manage the plug-in on admin panel.
 *
 * @author      Oleg Klenitsky <klenitskiy.oleg@mail.ru>
 * @version     4.2.0
 * @license     GPLv2 or later
 */

"use strict";

let swmEventSource = null;
document.addEventListener('click', function(event) {
  var closeButton = event.target.closest(".win-popup .btn-close");

  if (closeButton) {
    let popup = document.querySelector('.win-popup');
    if (popup) {
      popup.remove();
    }
  }
});

/**
 * Triggers a localized CSS flash animation on a specific DOM element by forcing a synchronous browser layout reflow.
 *
 * Removes any active animation style classes, reads the element's layout offset width to compel the rendering engine
 * to execute an immediate synchronous reflow calculation, and reapplies the target style class to smoothly trigger
 * visual highlighting of updated content matrices.
 *
 * @since 1.0.0
 *
 * @param {HTMLElement} element The target structural DOM node wrapper to flash.
 * @return {void}
 */
function swm7_trigger_highlight(element) {
  if (!element) return;
  element.classList.remove('swm-highlight-fade'); // Resetting the old class
  void element.offsetWidth;                       // Trigger a browser reflow to restart the animation.
  element.classList.add('swm-highlight-fade');    // Re-applying the class
}

/**
 * Establishes and orchestrates the persistent asynchronous Server-Sent Events (SSE) stream client.
 *
 * Evaluates the control element's state flags, automatically assembles secure endpoint target URLs
 * infused with anti-CSRF authorization hashes, and instantiates native web messaging interfaces.
 * Intercepts continuous incoming server data payloads, handles atomic layout parsing transformations,
 * dispatches specific network parameters to the primary background filtering data grid engines, triggers
 * real-time audio notifications, and dynamically injects localized sub-layout markup directly into
 * targeted metabox wrappers accompanied by reflow fade highlights.
 *
 * @since 1.0.0
 * @see swm7_trigger_highlight
 * @see swm7_send_table_ajax
 * @see playSWMNotification
 * @uses EventSource
 *
 * @return {void}
 */
function swm7_sse_backend() {
  const sseCheckbox = document.getElementById('sse');
  if (!sseCheckbox) return;

  // Since the click occurs on the wrapper `div`, we toggle the checkbox state manually.
  // (if the click didn't land on the checkbox itself)
  if (event && event.target.id !== 'sse') {
    sseCheckbox.checked = !sseCheckbox.checked;
  }

  // Если чекбокс ВКЛЮЧЕН — открываем поток обновлений
  if (sseCheckbox.checked) {
    if (swmEventSource === null) {
      // Constructing the URL to connect to the WordPress SSE hook
      // The ajaxurl variable and the nonce are retrieved from the script settings.
      const sseUrl = swm7Settings.ajaxurl + '?action=swm7_backend&_wpnonce=' + swm7Settings.nonce;

      swmEventSource = new EventSource(sseUrl);

      // Listening for messages from the server
      swmEventSource.onmessage = function(e) {
        let response;
        try {
          response = JSON.parse(e.data);
        } catch (err) {
          console.error('SiteWatchman: JSON parsing error', err);
          return;
        }

        // 1. Processing the initial connection status
        if (response.status === 'connected') {
          console.log('SiteWatchman Live: The stream has been successfully started. Monitoring is active.');
          const sseLabel = document.querySelector('label[for="sse"]');
          if (sseLabel) sseLabel.style.color = '#46b450'; // Highlight the checkbox in green.
          return;
        }

        // 2. Processing background ping (no changes in the database)
        if (response.status === 'ping') {
          return;
        }

        // 3. A new visit has been recorded. (response.fresh === true)
        if (response.fresh) {
          console.log('SiteWatchman Live: New activity detected!');

          if (swm7Settings.sound_alert) {
            playSWMNotification(1, 580, 'sine');
          }

          const activeRadio = document.querySelector('input[name="filter_level2_visit"]:checked');
          const filterValue = activeRadio ? activeRadio.value : 'all';

          // Читаем параметры сортировки и текущую страницу из адресной строки браузера
          const urlParams = new URLSearchParams(window.location.search);
          const currentOrderby = urlParams.get('orderby') || 'id';
          const currentOrder = urlParams.get('order') || 'desc';

          // Проверяем инпут на экране, если в URL пусто
          const pageInputManual = document.getElementById('current-page-selector');
          const currentPaged = urlParams.get('paged') || (pageInputManual ? pageInputManual.value : '1');

          // Обновляем таблицу, сохраняя вашу текущую страницу
          if (typeof swm7_send_table_ajax === 'function') {
            swm7_send_table_ajax({
              paged: currentPaged,
              orderby: currentOrderby,
              order: currentOrder,
              filter_level2_visit: filterValue
            });
          }

          // Live, targeted content updates for three meta boxes in the admin area.
          if (response.history_html) {
            const historyInside = document.querySelector('#swm7_history_meta_box .inside');
            if (historyInside) {
              historyInside.innerHTML = response.history_html;
              swm7_trigger_highlight(historyInside); // Highlighting History
            }
          }

          if (response.robots_html) {
            const robotsInside = document.querySelector('#swm7_robots_meta_box .inside');
            if (robotsInside) {
              robotsInside.innerHTML = response.robots_html;
              swm7_trigger_highlight(robotsInside);  // Robot Lighting
            }
          }

          if (response.blacklist_html) {
            const blacklistInside = document.querySelector('#swm7_blacklist_meta_box .inside');
            if (blacklistInside) {
              blacklistInside.innerHTML = response.blacklist_html;
              swm7_trigger_highlight(blacklistInside); // Blacklist Lighting
            }
          }
        }
      };

      swmEventSource.onerror = function() {
        // If the connection has closed but the checkbox is enabled, this indicates a scheduled stream restart initiated by the server.
        if (sseCheckbox.checked) {
          console.log('SSE: Scheduled stream update... Reconnecting...');
        } else {
          console.error('SSE: The connection was closed by the user.');
        }
      };
    }
  } else {
    // If the checkbox is unchecked, close the stream to avoid wasting server resources.
    if (swmEventSource !== null) {
      swmEventSource.close();
      swmEventSource = null;
    }
  }
}

// Protection: if the administrator leaves the page, the connection must be closed.
window.addEventListener('beforeunload', function() {
  if (swmEventSource !== null) {
    swmEventSource.close();
  }
});

/**
 * AJAX engine for managing the SiteWatchman table and statistics window.
 */
document.addEventListener('DOMContentLoaded', function() {
  console.log('SWM JS has been successfully launched...');

  /**
   * Helper function to determine which page to update (from the input)
   *
   * @return {number} Current page number context.
   */
  function swm7_get_current_page_val() {
    const pageInputManual = document.getElementById('current-page-selector');
    let paged = pageInputManual ? parseInt(pageInputManual.value, 10) : 1;
    return (isNaN(paged) || paged <= 0) ? 1 : paged;
  }

  const currentForm = document.getElementById('poststuff');

  if (currentForm) {
    // 1. Listening for changes to the main table's filter selects and tabs.
    currentForm.addEventListener('change', function(e) {
      if ( 'action' === e.target.name || 'action2' === e.target.name ) {
        return;
      }
      if ( 'checkbox' === e.target.type ) {
        return;
      }

      // Если кликнули по вкладке фильтра статусов визитов — сбрасываем пагинацию на 1 страницу
      if ( 'filter_level2_visit' === e.target.name ) {
        swm7_send_table_ajax({ paged: 1 });
      } else {
        // Для остальных селекторов (роли, страны) сохраняем текущую страницу
        swm7_send_table_ajax({ paged: swm7_get_current_page_val() });
      }
    });

    // 2. Listening for the main table lookup.
    const searchInput = currentForm.querySelector('input[name="filter_level1_search"]');
    if (searchInput) {
      let searchTimeout;
      searchInput.addEventListener('input', function() {
        clearTimeout(searchTimeout);
        if (searchInput.value.trim() === '') {
          // Если поиск очищен, сбрасываем на 1 страницу логов
          swm7_send_table_ajax({ paged: 1 });
        } else {
          searchTimeout = setTimeout(function() {
            // При вводе текста ищем на ТЕКУЩЕЙ выбранной странице
            swm7_send_table_ajax({ paged: swm7_get_current_page_val() });
          }, 500);
        }
      });
    }
  }

  // 3. Button delegation (for both utility buttons and bulk "Apply" actions)
  document.addEventListener('click', function(e) {
    // INTERCEPTING "APPLY" BUTTONS: Clicked the table's bulk action button
    if ( e.target && ( 'doaction' === e.target.id || 'doaction2' === e.target.id ) ) {
      e.preventDefault();
      // При массовом действии берем текущую страницу
      swm7_send_table_ajax({ is_bulk: true, paged: swm7_get_current_page_val() });
      return;
    }

    // The logic of the plugin's standard service buttons
    const btn = e.target.closest('.swm-service-btn');
    if (btn) {
      e.preventDefault();
      const serviceName = btn.getAttribute('data-service') || btn.value;
      const rowId = btn.getAttribute('data-id') || '';
      console.log('Clicked service:', serviceName, 'ID строки:', rowId);

      // 🔥Читаем текущую страницу из URL, чтобы не было сброса на 1 при вызове окна!
      const urlSearchParams = new URLSearchParams(window.location.search);
      const currentPaged = urlSearchParams.get('paged') || swm7_get_current_page_val();

      // Передаем правильный paged вместо жесткой единицы
      swm7_send_table_ajax({
        paged: currentPaged,
        btns_service: serviceName,
        row_id: rowId
      });

      return;
    }
  });

  // 4. Pagination, sorting, view switching (List/Excerpt View) AND TABS for the main table
  const tableContainer = document.getElementById('swm-table-container');
  if (tableContainer) {

    // 🔥 НОВЫЙ БЛОК: Ловим клики по вкладкам 2-го уровня здесь, так как они лежат внутри этого контейнера
    tableContainer.addEventListener('change', function(e) {
      if (e.target && 'filter_level2_visit' === e.target.name) {
        // Вызываем AJAX-движок, принудительно сбрасывая пагинацию на 1 страницу
        swm7_send_table_ajax({ paged: 1 });
      }
    });

    // ВАШ СТАРЫЙ КОД ОСТАЕТСЯ БЕЗ ИЗМЕНЕНИЙ: Логика кликов по ссылкам пагинации и сортировки
    tableContainer.addEventListener('click', function(e) {
      // Clicked the view switcher (List/Excerpt View)
      const viewToggle = e.target.closest('.swm-view-toggle');
      if (viewToggle) {
        e.preventDefault();
        const targetMode = viewToggle.getAttribute('data-mode') || 'list';

        // Сохраняем текущую страницу при переключении режима
        swm7_send_table_ajax({
          mode: targetMode,
          paged: swm7_get_current_page_val()
        });
        return;
      }

      // Clicked on pagination or column sorting.
      const link = e.target.closest('.tablenav-pages a, .manage-column.sortable a, .manage-column.sorted a');
      if (link) {
        e.preventDefault();
        const urlParams = new URLSearchParams(new URL(link.href).search);
        swm7_send_table_ajax({
          paged: urlParams.get('paged') || 1,
          orderby: urlParams.get('orderby') || '',
          order: urlParams.get('order') || 'desc'
        });
      }
    });
  }

  // 5. STATISTICS WINDOW LOGIC: Listen for changes to the radio buttons and statistics selectors.
  document.addEventListener('change', function(e) {
    const winStat = e.target.closest( '#popup_win_stat' );
    if (winStat) {
      swm7_refresh_stat_popup_ajax();
    }
  });

  // 6. CRON WINDOW LOGIC: Listen for Delete and Refresh button events.
  document.addEventListener( 'click', function( e ) {
    const winCrone = e.target.closest( '#popup_win_cron' );
    if (winCrone) {
      const btn = e.target.closest( 'button[data-action]' );
      if (btn) {
        e.preventDefault();
        const btnAction = btn.dataset.action;
        swm7_refresh_cron_popup_ajax(btnAction);
      }
    }
  });
});

/**
 * Transmits an asynchronous multipart data stream to compile dynamic analytical reports within the statistics panel.
 *
 * Implements a temporary UI blocking overlay containing animated visual activity indicators, aggregates current data
 * filter parameters utilizing high-performance form data serialization objects, and executes a remote network call.
 * Decodes the resulting server layout properties to update counter elements inside the navigation tabs, handles real-time
 * structural view routing between HTML grids and vector charts, and delegates parameter metrics to specialized rendering engines.
 *
 * @since 1.0.0
 * @see swm7_trigger_highlight
 * @see swm7_graph_statistic
 * @uses fetch
 *
 * @return {void}
 */
function swm7_refresh_stat_popup_ajax() {
  const form = document.getElementById('popup_win_stat');
  const container = document.getElementById('swm-stat-dynamic-container');
  const graphContainer = document.getElementById('swm-graph-container');

  if (!form || !container) {
    return;
  }

  // Отображаем спиннер загрузки
  container.innerHTML = '<div style="text-align:center; padding:30px;"><span class="spinner is-active" style="float:none; margin:0 auto;"></span> Загрузка статистики...</div>';

  const formData = new FormData(form);
  formData.append('action', 'swm7_get_popup_stat_ajax');

  const targetUrl = typeof swm7Settings.ajaxurl !== 'undefined' ? swm7Settings.ajaxurl : '/wp-admin/admin-ajax.php';

  fetch(targetUrl, {
    method: 'POST',
    body: formData
  })
  .then(response => {
    if (!response.ok) {
      throw new Error('Network error: ' + response.status);
    }
    return response.json();
  })
  .then(response => {
    if (response.success && response.data) {
      const data = response.data;

      // Обновляем числовые счетчики во вкладках
      if (data.counters) {
        const counters = data.counters;
        if (document.getElementById('cnt_allTotal')) document.getElementById('cnt_allTotal').textContent = counters.all_total;
        if (document.getElementById('cnt_visitsTotal')) document.getElementById('cnt_visitsTotal').textContent = counters.visits_total;
        if (document.getElementById('cnt_successTotal')) document.getElementById('cnt_successTotal').textContent = counters.success_total;
        if (document.getElementById('cnt_failedTotal')) document.getElementById('cnt_failedTotal').textContent = counters.failed_total;
        if (document.getElementById('cnt_robotsTotal')) document.getElementById('cnt_robotsTotal').textContent = counters.robots_total;
        if (document.getElementById('cnt_blacklistTotal')) document.getElementById('cnt_blacklistTotal').textContent = counters.black_list_total;
      }

      // Вывод контента: Таблица или График
      if (data.type === 'table') {
        if (graphContainer) graphContainer.style.display = 'none';
        container.style.display = 'block';
        container.innerHTML = data.html;

        if (typeof swm7_trigger_highlight === 'function') {
          swm7_trigger_highlight(container);
        }
      } else if (data.type === 'graph') {
        container.style.display = 'none';
        container.innerHTML = '';

        if (graphContainer) {
          graphContainer.style.display = 'block';
        }

        if (typeof swm7_graph_statistic === 'function' && data.graphData) {
          swm7_graph_statistic(data.graphData);
        }
      }
    } else {
      const errorText = response.data || 'Unknown server error';
      container.innerHTML = `<p style="text-align:center; color:#dc3232; padding:20px;">Error: ${errorText}</p>`;
    }
  })
  .catch(error => {
    console.error('SWM AJAX Stat Error:', error);
    container.innerHTML = '<p style="text-align:center; color:#dc3232; padding:20px;">Failed to load statistics data.</p>';
  });
}

/**
 * Executes a remote asynchronous request to modify background automation schedules and update the cron interface layout.
 *
 * Deploys visual processing feedback messages within the modal status bar, builds complex multipart data payloads containing
 * explicit targeted task operation keys, and establishes a secure network connection. Intercepts incoming serialized JSON blocks,
 * smoothly swaps the outer HTML nodes of the layout table structure with freshly generated backend grids, and implements
 * a delayed recursive execution sequence to rebuild tabular metrics following task deletion.
 *
 * @since 1.0.0
 * @uses fetch
 *
 * @param {string} btnAction The structural automation command string token representing the action type ('delete'|'refresh').
 * @return {void}
 */
function swm7_refresh_cron_popup_ajax( btnAction ) {
  const cronForm = document.getElementById( 'popup_win_cron' );
  const msgSpan  = document.getElementById( 'cron-cmd-msg' );

  if ( ! cronForm ) return;

  // Очищаем прошлое сообщение перед новым запросом
  if ( msgSpan ) {
    msgSpan.style.opacity = '0.5';
    msgSpan.textContent = 'Обработка запроса...';
  }

  const formData = new FormData( cronForm );
  formData.append( 'action', 'swm7_manage_cron_tasks_ajax' );
  formData.append( 'btn_action', btnAction ); // Передаем delete или refresh

  fetch( swm7Settings.ajaxurl, {
    method: 'POST',
    body: formData
  })
  .then( response => {
    if ( ! response.ok ) {
      throw new Error( 'Network error: ' + response.status );
    }
    return response.json(); // Ждем JSON-ответ от бэкенда
  })
  .then( responseData => {
    if ( msgSpan ) {
      msgSpan.style.opacity = '1';

      if ( responseData.success && responseData.data && responseData.data.message ) {
        msgSpan.textContent = responseData.data.message;

        // If the backend returns HTML, we immediately update the contents of the Cron window on the fly.
        if ( responseData.data.html ) {
          const popupContainer = cronForm.closest( '.swm-modal-win-cron' ) || cronForm;
          // Locate the popup body and smoothly replace its content with the new markup.
          const popupBody = popupContainer.querySelector( '.popup-body' );
          if ( popupBody ) {
            popupBody.outerHTML = responseData.data.html;
          }
        }

        // We trigger the automatic list update ONLY after the successful deletion of tasks.
        if ( responseData.data.message.includes( 'removed' ) ) {
          setTimeout( () => {
            swm7_refresh_cron_popup_ajax( 'refresh' );
          }, 1500 );
        }
      } else {
        msgSpan.textContent = '⚠️ Failed to parse the server response.';
      }
    }
  })
  .catch( error => {
    if ( msgSpan ) {
      msgSpan.style.opacity = '1';
      msgSpan.textContent = '❌ Server network error.';
    }
    console.error( 'SWM Cron AJAX Error:', error );
  });
}

/**
 * Submits structured visitor restriction metadata to the database and handles proactive local DOM state updates.
 *
 * Triggers native browser input constraint validation routines prior to transmission, deploys visual transaction indicators,
 * and extracts user configuration timelines and string descriptions. Implements an immediate, low-level string regex parsing pass
 * on active input identifiers to isolate target network addresses and surgically updates adjacent chronological cells within
 * the visible layout grid before transmitting payloads. Asynchronously saves parameters via background fetch processes, clears
 * active memory states, updates the primary logs view container, and chains modal exit actions to inject reflow fade animations.
 *
 * @since 1.0.0
 * @see swm7_send_table_ajax
 * @see swm7_trigger_highlight
 * @uses fetch
 *
 * @param {HTMLFormElement} form The active block management configuration input container object.
 * @param {number}          id   The unique primary database identity key matching the target log entry.
 * @return {void}
 */
function swm7_blacklist( form, id ) {

  // Заставляем браузер проверить required-поля встроенными средствами.
  if ( form && ! form.checkValidity() ) {
    form.reportValidity();
    return;
  }

  // Элемент для вывода уведомлений
  const msgSpan = document.getElementById( 'msg_blacklist' );
  if ( msgSpan ) {
    msgSpan.innerHTML = 'Saving...';
    msgSpan.style.color = '#333';
  }

  const startDate  = document.getElementById( 'ban_start_date' ).value;
  const endDate    = document.getElementById( 'ban_end_date' ).value;
  const banMessage = document.getElementById( 'ban_message' ).value;

  const nonceInput = document.querySelector( 'input[name="swm7_nonce"]' );
  const nonceValue = nonceInput ? nonceInput.value : '';

  const bodyData = {
    action: 'swm7_blacklist_ajax',
    swm7_nonce: nonceValue,
    id: id,
    ban_start_date: startDate,
    ban_end_date: endDate,
    ban_message: banMessage
  };

  const url = typeof swm7Settings.ajaxurl !== 'undefined' ? swm7Settings.ajaxurl : '/wp-admin/admin-ajax.php';

  // === ХИРУРГИЧЕСКОЕ ОБНОВЛЕНИЕ ДАТ В МЕТАБОКСЕ ПЕРЕД ОТПРАВКОЙ ===
  // Нам не нужен ответ сервера, чтобы поменять текст. Мы знаем IP и новые даты прямо сейчас!
  const ipField = document.getElementById('ip_info');
  let currentIp = '';
  if (ipField && ipField.value) {
    const ipMatch = ipField.value.match(/IP Address:\s*([^\s\n\(\r\)]+)/);
    if (ipMatch && ipMatch[1]) {
      currentIp = ipMatch[1].trim();
    }
  }

  if (currentIp !== '') {
    // Ищем в метабоксе ячейку, в которой написан наш редактируемый IP-адрес
    const gridRows = document.querySelectorAll('#swm7_blacklist_meta_box .swm-grid-table div');

    for (let i = 0; i < gridRows.length; i++) {
      if (gridRows[i].textContent.trim() === currentIp) {
        // Мы нашли нужную строку!
        // В Grid-структуре ядра перед ячейкой IP (индекс i) идут:
        // i - 2 : Ячейка Start Date
        // i - 1 : Ячейка End Date
        if (gridRows[i - 2] && gridRows[i - 1]) {
          gridRows[i - 2].textContent = startDate;  // Накатываем новую дату старта
          gridRows[i - 1].textContent = endDate;    // Накатываем новую дату окончания
          console.log('SiteWatchman: Данные в метабоксе успешно изменены на уровне DOM.');
        }
        break;
      }
    }
  }

  // 1. Отправляем запрос на физическое сохранение данных в базу
  fetch( url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams( bodyData )
  } )
  .then( response => response.json() )
  .then( data => {
    if ( data.success ) {
      // Получаем чистое локальное время (ЧЧ:ММ:СС)
      const cleanTime = new Date().toLocaleTimeString();

      // Выводим короткое сообщение об успехе зеленым цветом в окне
      if ( msgSpan ) {
        const successMsg = ( data.data && data.data.message ) ? data.data.message : 'Data successfully saved.';
        msgSpan.innerHTML = `${successMsg} (${cleanTime})` + '<br><span style="color: black;"><strong>⚠️ Security Note:</strong> Disable Attack Analyzer before editing system files.</span>';
        msgSpan.style.color = 'green';
      }

      // 2. ОБНОВЛЕНИЕ ТАБЛИЦЫ В ФОНЕ:
      const urlSearchParams = new URLSearchParams(window.location.search);
      const currentPaged = urlSearchParams.get('paged') || '1';

      if (typeof swm7_send_table_ajax === 'function') {
        swm7_send_table_ajax({
          paged: currentPaged
        });
      }

      // 3. МГНОВЕННАЯ АНИМАЦИЯ ПРИ НАЖАТИИ НА КРЕСТИК:
      const closeButton = form.closest('.win-popup').querySelector('.btn-close');
      if (closeButton) {
        closeButton.onclick = function() {
          let popup = document.querySelector('.win-popup');
          if (popup) {
            popup.remove(); // Удаляем серое окно

            const blacklistMetaBox = document.getElementById('swm7_blacklist_meta_box');
            if (blacklistMetaBox) {
              // Запускаем анимацию мигания, на экране уже 100% красуются новые измененные даты
              if (typeof swm7_trigger_highlight === 'function') {
                swm7_trigger_highlight(blacklistMetaBox);
              }
            }
          }
        };
      }

    } else {
      if ( msgSpan ) {
        const errorMsg = typeof data.data === 'string' ? data.data : 'Error saving data.';
        msgSpan.innerHTML = `Error: ${errorMsg}`;
        msgSpan.style.color = 'red';
      }
    }
  } )
  .catch( error => {
    if ( msgSpan ) {
      msgSpan.innerHTML = 'Error: Connection failed.';
      msgSpan.style.color = 'red';
    }
    console.error( 'AJAX error:', error );
  } );
}

/**
 * Orchestrates multi-tier asynchronous data grid synchronization, historical state history navigation, and bulk row mutations.
 *
 * Resolves active filtering parameters across composite DOM scopes including client role levels, structural time matrices,
 * international country maps, and text search fields. Seamlessly updates browser URL footprints using HTML5 History state transitions
 * with unified parameter maps, compiles multipart request parameters, and routes commands to secure endpoints. Handles response parsing,
 * injects targeted color notifications, replaces full tabular layout nodes on the fly, updates concurrent metabox grids using isolated
 * DOMParser structures, and dynamically provisions sandboxed maps or terminal shells based on returning layout routing variables.
 *
 * @since 1.0.0
 * @see initSiteWatchmanNativeMap
 * @see swm7_console
 * @see swm7_trigger_highlight
 * @uses fetch
 * @uses DOMParser
 *
 * @param {Object} [params]                      Optional. Extensible configuration variables containing explicit state refinements.
 * @param {number} [params.paged]                Target pagination index mapping the requested log segment.
 * @param {string} [params.orderby]              Canonical column identity field assigned for database collation queries.
 * @param {string} [params.order]                Sorting vector constraint mapping direction parameters ('asc'|'desc').
 * @param {string} [params.filter_level2_visit]  Active connection status tab filter override token.
 * @param {string} [params.btns_service]         Target service subsystem routing identifier token.
 * @param {number|string} [params.row_id]        Unique identifier tracking specific rows designated for utility actions.
 * @param {boolean} [params.is_bulk]             Flag triggering collective processing algorithms for checked data vectors.
 * @return {void}
 */
function swm7_send_table_ajax(params) {
  params = params || {};
  const tableContainer = document.getElementById('swm-table-container');
  const nonceInput = document.querySelector('input[name="swm7_nonce"]');
  const nonceValue = nonceInput ? nonceInput.value : '';

  // Создаем один общий экземпляр для чтения текущих GET-параметров
  const urlSearchParams = new URLSearchParams(window.location.search);

  // Находим элементы напрямую в DOM, игнорируя вложенность форм
  const activeRadio = document.querySelector('input[name="filter_level2_visit"]:checked');
  const currentTab  = params.filter_level2_visit || activeRadio?.value || urlSearchParams.get('filter_level2_visit') || 'all';

   const page            = document.querySelector('[name="page"]')?.value || urlSearchParams.get('page') || 'swm7_visitors';
  const pageInputManual  = document.getElementById('current-page-selector');
  const paged            = params.paged || (pageInputManual && pageInputManual.value.trim() !== '' ? pageInputManual.value : null) || urlSearchParams.get('paged') || '1';
  const mode             = params.mode || urlSearchParams.get('mode') || 'list';

  // 1. Находим элементы напрямую в DOM по новым именам
  const roleElement    = document.querySelector('[name="filter_level1_role"]');
  const timeElement    = document.querySelector('[name="filter_level1_time"]');
  const countryElement = document.querySelector('[name="filter_level1_country"]');
  const searchElement  = document.querySelector('[name="filter_level1_search"]');

  const filter_role    = roleElement    ? roleElement.value    : (urlSearchParams.get('filter_level1_role') || '');
  const filter_time    = timeElement    ? timeElement.value    : (urlSearchParams.get('filter_level1_time') || '');
  const filter_country = countryElement ? countryElement.value : (urlSearchParams.get('filter_level1_country') || '');
  const filter_search  = searchElement  ? searchElement.value  : (urlSearchParams.get('filter_level1_search') || '');
  const btns_service   = params.btns_service || urlSearchParams.get('btns_service') || '';

  // СБОР МАССОВЫХ ДЕЙСТВИЙ
  const bulkSelectTop    = document.getElementById('bulk-action-selector-top') || document.querySelector('select[name="action"]');
  const bulkSelectBottom = document.getElementById('bulk-action-selector-bottom') || document.querySelector('select[name="action2"]');
  const chosenAction     = (bulkSelectTop && bulkSelectTop.value !== '-1') ? bulkSelectTop.value : (bulkSelectBottom ? bulkSelectBottom.value : '-1');

  // Собираем ID отмеченных строк
  const checkedBoxes     = document.querySelectorAll('input[name="bulk_ids[]"]:checked') || [];
  const selectedBulkIds  = Array.from(checkedBoxes).map(cb => cb.value);

  // Синхронизируем параметры с URL браузера с использованием НОВЫХ унифицированных имен
  const urlParams = new URLSearchParams();
  if (page) urlParams.set('page', page);
  if (paged) urlParams.set('paged', paged);
  if (mode) urlParams.set('mode', mode);
  if (currentTab && currentTab !== 'all') urlParams.set('filter_level2_visit', currentTab);
  if (filter_role) urlParams.set('filter_level1_role', filter_role);
  if (filter_time) urlParams.set('filter_level1_time', filter_time);
  if (filter_country) urlParams.set('filter_level1_country', filter_country);
  if (filter_search) urlParams.set('filter_level1_search', filter_search);

  let currentPath = window.location.pathname;
  if (currentPath.includes('admin-ajax.php')) {
    currentPath = currentPath.replace('admin-ajax.php', 'admin.php');
  }
  window.history.pushState({ path: currentPath + '?' + urlParams.toString() }, '', currentPath + '?' + urlParams.toString());

  // 2. Формируем тело POST-запроса к AJAX-обработчику WordPress
  const bodyData = new URLSearchParams();
  bodyData.set('action', 'swm7_filter_table_ajax');
  bodyData.set('swm7_nonce', nonceValue);
  bodyData.set('page', page);
  bodyData.set('paged', paged);
  bodyData.set('orderby', params.orderby || urlSearchParams.get('orderby') || document.querySelector('[name="orderby"]')?.value || '');
  bodyData.set('order', params.order || urlSearchParams.get('order') || document.querySelector('[name="order"]')?.value || 'desc');
  bodyData.set('filter_level2_visit', currentTab);
  bodyData.set('mode', mode);
  bodyData.set('filter_level1_role', filter_role);
  bodyData.set('filter_level1_time', filter_time);
  bodyData.set('filter_level1_country', filter_country);
  bodyData.set('filter_level1_search', filter_search);
  bodyData.set('btns_service', btns_service);

  // We pass the row ID to the backend
  const finalRowId = params.row_id || params.id || '';
  if (finalRowId) {
    bodyData.set('id', finalRowId.toString());
  }

  // Synchronizing the bulk action.
  if (btns_service === 'blacklist') {
    bodyData.set('swm7_bulk_action', 'blacklist');
  } else {
    bodyData.set('swm7_bulk_action', (params.is_bulk && chosenAction !== '-1') ? chosenAction : '-1');
  }

  bodyData.set('bulk_ids', selectedBulkIds.join(','));

  // Clear the bulk action selectors on the screen during standard filtering.
  if (!params.is_bulk) {
    if (bulkSelectTop) bulkSelectTop.value = '-1';
    if (bulkSelectBottom) bulkSelectBottom.value = '-1';
  }

  const popupSpinner = document.querySelector('.win-popup .spinner');
  if (popupSpinner) {
      popupSpinner.classList.add('is-active');
  }

  // 3. Sending AJAX request.
  fetch(swm7Settings.ajaxurl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: bodyData.toString()
  })
  .then(response => {
    // Проверка пустого выбора до обработки основного ответа сервера
    if (params.is_bulk && selectedBulkIds.length === 0) {
      const noticeContainer = document.getElementById('swm-ajax-notice-container');
      if (noticeContainer) {
        noticeContainer.innerHTML = `
          <div id="swm-notice" class="swm-notice-custom" style="background: #fff; border-left: 4px solid #dba617; box-shadow: 0 1px 1px 0 rgba(0,0,0,.1); margin: 20px 0 15px 0; padding: 1px 38px 1px 12px; position: relative;">
              <p style="margin: 0.5em 0; padding: 2px; font-size: 13px; line-height: 1.5; color: #1d2327;">
                  No records selected for bulk actions
              </p>
              <button type="button" class="swm-notice-dismiss" style="background: none; border: none; color: #787c82; cursor: pointer; padding: 9px; position: absolute; right: 1px; top: 50%; transform: translateY(-50%);">
                  <span class="dashicons dashicons-dismiss" style="font-size: 16px; width: 16px; height: 16px; vertical-align: middle;"></span>
                  <span class="screen-reader-text">Скрыть это уведомление.</span>
              </button>
          </div>
        `;
      }
      return;
    }
    if (!response.ok) {
      throw new Error('Сеть ответила с ошибкой: ' + response.status);
    }
    return response.json();
  })
  .then(response => {
    if (response && response.success && response.data) {

      // === Dynamic display of three color types of notices ===
      const noticeContainer = document.getElementById('swm-ajax-notice-container');
      if (noticeContainer) {
        if (response.data.notice_text) {
            let borderColor = '#00a32a';
            if (response.data.notice_type === 'warning') {
                borderColor = '#dba617';
            } else if (response.data.notice_type === 'error') {
                borderColor = '#d63638';
            }

            const noticeHTML = `
                <div id="swm-notice" class="swm-notice-custom" style="background: #fff; border-left: 4px solid ${borderColor}; box-shadow: 0 1px 1px 0 rgba(0,0,0,.1); margin: 20px 0 15px 0; padding: 1px 38px 1px 12px; position: relative;">
                    <p style="margin: 0.5em 0; padding: 2px; font-size: 13px; line-height: 1.5; color: #1d2327;">
                        ${response.data.notice_text}
                    </p>
                    <button type="button" class="swm-notice-dismiss" style="background: none; border: none; color: #787c82; cursor: pointer; padding: 9px; position: absolute; right: 1px; top: 50%; transform: translateY(-50%);">
                        <span class="dashicons dashicons-dismiss" style="font-size: 16px; width: 16px; height: 16px; vertical-align: middle;"></span>
                        <span class="screen-reader-text">Скрыть это уведомление.</span>
                    </button>
                </div>
            `;
            noticeContainer.innerHTML = noticeHTML;
        } else {
            noticeContainer.innerHTML = '';
        }
      }

      // We update the table container's HTML
      if (response.data.html && tableContainer) {
        tableContainer.innerHTML = response.data.html;
        console.log('The visits table container has been successfully updated.');

        // Принудительно обновляем содержимое метабокса Черного Списка свежими данными
        if (response.data && response.data.blacklist_html) {
          const blacklistGrid = document.querySelector('#swm7_blacklist_meta_box .swm-grid-table');
          if (blacklistGrid) {
            // Вырезаем из пришедшего HTML только внутренние строки, чтобы не дублировать саму сетку
            const parser = new DOMParser();
            const doc = parser.parseFromString(response.data.blacklist_html, 'text/html');
            const newGrid = doc.querySelector('.swm-grid-table');
            if (newGrid) {
              blacklistGrid.innerHTML = newGrid.innerHTML;
            } else {
              blacklistGrid.innerHTML = response.data.blacklist_html;
            }
          }
        }

        // Стандартный обход остальных метабоксов для запуска анимации
        const boxes = ['history', 'robots', 'blacklist'];
        boxes.forEach(box => {
          const inside = document.querySelector('#swm7_' + box + '_meta_box .inside');
          if (inside) {
            if (typeof swm7_trigger_highlight === 'function') {
              swm7_trigger_highlight(inside);
            } else {
              inside.classList.remove('swm-highlight-fade');
              void inside.offsetWidth;
              inside.classList.add('swm-highlight-fade');
            }
          }
        });
      }

      if (response.data.redirect_url) {
         window.open(response.data.redirect_url, '_blank');
      }

      if (response.data.popup || (params && params.btns_service === 'debug_log')) {
        const oldPopup = document.querySelector('.win-popup');
        if (oldPopup) oldPopup.remove();

        let popupContent = response.data.popup;
        if (!popupContent && params.btns_service === 'debug_log') {
          popupContent = `<div class="win-popup" id="swm-debug-popup"><div class="popup-content" style="background:#222; color:#fff; padding:20px; border-radius:5px;"><h3>Debug.log</h3><p style="color:#00ff00;">Файл логов успешно очищен!</p><button class="button" onclick="this.closest('.win-popup').remove()">Закрыть</button></div></div>`;
        }

        if (popupContent) {
          const tempDiv = document.createElement('div');
          tempDiv.innerHTML = popupContent;
          document.body.appendChild(tempDiv.firstElementChild);
          console.log('The popup has been successfully added to the DOM..');

          // Ищем карту и инициализируем.
          const mapContainer = document.getElementById( 'swm-map' );
          if ( mapContainer ) {
            initSiteWatchmanNativeMap( mapContainer );
          }
        }

        if (params && params.btns_service === 'console' && typeof swm7_console === 'function') {
          counter = 0;
          swm7_console();
        }
      }
    }
  })
  .catch(error => console.error('Critical AJAX network failure:', error))
  .finally(() => {
    const popupSpinner = document.querySelector('.win-popup .spinner');
    if (popupSpinner) {
        popupSpinner.classList.remove('is-active');
    }
  });
}

/**
 * Intercepting the submission of the main form.
 */
const mainForm = document.getElementById('poststuff');
if (mainForm) {
  mainForm.addEventListener('submit', function(e) {
    const submitter = e.submitter || document.activeElement;

    // IDLENSE EXIT: If the form was sent using the Apply button, we exit completely,
    // allowing WordPress to execute the native PHP process_bulk_action() normally
    if ( submitter && ( 'doaction' === submitter.id || 'doaction2' === submitter.id ) ) {
      return;
    }

    // Remove the default page reload triggered by pressing Enter during search or filtering.
    e.preventDefault();
    // Instead of a reload, we trigger an AJAX call.
    swm7_send_table_ajax({ paged: 1 });
  });
}

/**
 * Изолированная обработка ручного ввода номера страницы по нажатию Enter.
 * Строго заперта внутри инпута пагинации, чтобы не мешать форме и метабоксам.
 */
document.addEventListener('keydown', function(e) {
  if (e.target && 'current-page-selector' === e.target.id && e.keyCode === 13) {
    e.preventDefault();
    e.stopPropagation();

    var pageSelector = document.getElementById('current-page-selector');
    var targetPage = pageSelector ? parseInt(pageSelector.value, 10) : 1;
    if (isNaN(targetPage) || targetPage <= 0) {
      targetPage = 1;
    }

    // Принудительно передаем введенную страницу в AJAX-движок
    swm7_send_table_ajax({ paged: targetPage });
  }
});

/**
 * Compiles aggregated environment traffic metrics and instantiates responsive interactive pie charts via Chart.js.
 *
 * Verifies canvas rendering context availability, safely destroys pre-existing instance allocations to mitigate memory leaks or layer mirroring anomalies,
 * maps dynamic selector categories ('browser'|'device'|'platform'), and normalizes multi-dimensional telemetry objects into isolated parallel arrays.
 * Provides fallback routines to wipe visual buffers and inject stylized text messages directly onto the canvas plane when datasets are empty,
 * constructs rich color palettes, and enforces strict alignment constraints to optimize legend positioning parameters.
 *
 * @since 1.0.0
 * @uses Chart
 *
 * @param {Object} dataResponse Multi-level analytical traffic datasets generated by the database engine.
 * @return {void}
 */
function swm7_graph_statistic(dataResponse) {
    var ctx = document.getElementById('swm7_chart_canvas');
    if (!ctx) {
        console.error('SWM Error: Canvas element for Chart.js not found.');
        return;
    }

    // Уничтожаем старый экземпляр, чтобы избежать наложения при переключении вкладок
    if (window.swmMyChartInstance) {
        window.swmMyChartInstance.destroy();
    }

    var labels = [];
    var chartData = [];

    // Определяем текущий выбранный срез (browser, device или platform)
    const selectElement = document.getElementById('graph_type');
    const graphType = selectElement ? selectElement.value : 'browser';

    // Безопасно извлекаем внутренний объект (например, dataResponse.browser)
    var rawStats = null;
    if (dataResponse && typeof dataResponse === 'object') {
        if (dataResponse[graphType]) {
            rawStats = dataResponse[graphType];
        } else if (!dataResponse.hasOwnProperty('browser') && !dataResponse.hasOwnProperty('device') && !dataResponse.hasOwnProperty('platform')) {
            // Защита на случай, если пришел чистый объект без обертки
            rawStats = dataResponse;
        }
    }

    // Раскладываем ключи и значения в массивы для Chart.js
    if (rawStats && typeof rawStats === 'object') {
        Object.keys(rawStats).forEach(function(key) {
            if (key.trim() !== '') {
                labels.push(key);               // Название (например: Chrome)
                chartData.push(rawStats[key]);  // Количество (например: 4969)
            }
        });
    }

    // Если данных нет, пишем уведомление прямо на холсте
    if (labels.length === 0) {
        var chartCtx = ctx.getContext('2d');
        chartCtx.clearRect(0, 0, ctx.width, ctx.height);
        chartCtx.font = "14px Arial";
        chartCtx.fillStyle = "#666";
        chartCtx.textAlign = "center";
        chartCtx.fillText("No data available for the selected criteria", ctx.width / 2, ctx.height / 2);
        return;
    }

    // Инициализируем секторную диаграмму («шайбу»)
    window.swmMyChartInstance = new Chart(ctx.getContext('2d'), {
        type: 'pie',
        data: {
            labels: labels,
            datasets: [{
                data: chartData,
                backgroundColor: [
                    'rgba(54, 162, 235, 0.7)',
                    'rgba(255, 99, 132, 0.7)',
                    'rgba(255, 205, 86, 0.7)',
                    'rgba(75, 192, 192, 0.7)',
                    'rgba(153, 102, 255, 0.7)',
                    'rgba(255, 159, 64, 0.7)',
                    'rgba(201, 203, 207, 0.7)'
                ],
                borderColor: [
                    'rgba(54, 162, 235, 1)',
                    'rgba(255, 99, 132, 1)',
                    'rgba(255, 205, 86, 1)',
                    'rgba(75, 192, 192, 1)',
                    'rgba(153, 102, 255, 1)',
                    'rgba(255, 159, 64, 1)',
                    'rgba(201, 203, 207, 1)'
                ],
                borderWidth: 1
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                title: {
                  display: true,
                  fullSize: false, // Отключаем растягивание на весь холст
                  align: 'center',  // Центрируем строго по контенту графика, а не холста
                  text: graphType.charAt(0).toUpperCase() + graphType.slice(1) + ' visitors to the site:',
                  font: {
                      size: 14,
                      weight: 'bold'
                  },
                  padding: {
                      top: 10,
                      bottom: 10
                  }
              },
              legend: {
                  display: true,
                  position: 'right' // Выносим легенду вправо, как в Google Charts
              }
            }
        }
    });
}

// Smooth-close handler for a custom AJAX notification
document.addEventListener('click', function(e) {
  const dismissBtn = e.target.closest('.swm-notice-dismiss');
  if (dismissBtn) {
    const noticeElement = document.getElementById('swm-notice');
    if (noticeElement) {
      noticeElement.style.transition = 'opacity 0.25s ease';
      noticeElement.style.opacity = '0';
      setTimeout(() => {
        noticeElement.remove();
      }, 250);
    }
  }
});

/**
 * Generates and executes a localized real-time auditory signal utilizing the low-level Web Audio API architecture.
 *
 * Checks for hardware synthesis environment compliance across modern and legacy vendor prefixes, instantiates
 * an unbuffered audio generation context, binds a raw oscillator wave generator alongside an electronic gain node,
 * maps custom frequency models, and implements a progressive exponential decay function to seamlessly fade output amplitudes,
 * thereby suppressing signal cutting clicks before releasing thread resources.
 *
 * @since 1.0.0
 * @uses AudioContext
 * @uses OscillatorNode
 * @uses GainNode
 *
 * @param {number} [duration=1]       The temporal playback constraint measured in total elapsed seconds.
 * @param {number} [frequency=580]    The core structural wave sound pitch expressed in Hertz.
 * @param {string} [type='sine']      The mathematical wave geometry mapping timber characteristics ('sine'|'square'|'triangle'|'sawtooth').
 * @return {void}
 */
function playSWMNotification(duration = 1, frequency = 580, type = 'sine') {
  try {
    // 1. Initialize the audio context (supports modern standards).
    const AudioContext = window.AudioContext || window.webkitAudioContext;
    if (!AudioContext) return;

    const audioCtx = new AudioContext();

    // 2. We create an oscillator (sound wave generator) and a volume node (GainNode).
    const oscillator = audioCtx.createOscillator();
    const gainNode = audioCtx.createGain();

    // Configure the sound wave type and frequency.
    oscillator.type = type;
    oscillator.frequency.setValueAtTime(frequency, audioCtx.currentTime);

    // 3. Smooth sound fade-out at the end to avoid a sharp click.
    gainNode.gain.value =.5;
    gainNode.gain.setValueAtTime(0.3, audioCtx.currentTime);
    gainNode.gain.exponentialRampToValueAtTime(0.001, audioCtx.currentTime + duration);

    // 4. Connecting the nodes: Oscillator -> Volume -> Device speakers.
    oscillator.connect(gainNode);
    gainNode.connect(audioCtx.destination);

    // 5. We are starting generation and scheduling a shutdown.
    oscillator.start(audioCtx.currentTime);
    oscillator.stop(audioCtx.currentTime + duration);

  } catch (error) {
    console.warn('SWM Audio: Failed to play the signal.', error);
  }
}

/**
 * Initializes the interactive Leaflet mapping engine, resolves geographical coordinates, and mounts tactical location markers.
 *
 * Verifies library compliance and container node validity, applies core style wrappers, and extracts dual-tier
 * geographic coordinates mapping base provider metrics alongside exact browser GPS markers. Implements dynamic bounding box
 * fallbacks for unrecorded datasets, establishes tile layers cross-referenced with public repositories, and places distinct
 * visual indicators for spatial telemetry. Scales viewport coordinates utilizing automated bounding geometry, and fires a delayed
 * layout recalculation sequence to eliminate gray canvas anomalies inside hidden modal states.
 *
 * @since 1.0.0
 * @uses L.map
 * @uses L.tileLayer
 * @uses L.circleMarker
 * @uses L.marker
 *
 * @param {HTMLElement} container The target map DOM element anchor holding coordinate datasets.
 * @return {void}
 */
function initSiteWatchmanNativeMap( container ) {
  if ( typeof L === 'undefined' || !container ) {
    return;
  }

  container.classList.add( 'leaflet-container' );

  var pLat = parseFloat( container.dataset.plat ) || 0;
  var pLon = parseFloat( container.dataset.plon ) || 0;
  var uLat = parseFloat( container.dataset.ulat ) || 0;
  var uLon = parseFloat( container.dataset.ulon ) || 0;

  if ( ! pLat && ! pLon && ! uLat && ! uLon ) {
    container.innerHTML = '<p style="padding:20px; text-align:center; color:#666; font-family:monospace; background:#f9f9f9; margin:0; height:100%; box-sizing:border-box; display:flex; align-items:center; justify-content:center;">No map coordinates recorded.</p>';
    return;
  }

  var startLat = uLat ? uLat : ( pLat ? pLat : 0 );
  var startLon = uLon ? uLon : ( pLon ? pLon : 0 );
  var defaultZoom = uLat ? 14 : 7;

  var map = L.map( container ).setView( [ startLat, startLon ], defaultZoom );

  L.tileLayer( 'https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
    maxZoom: 19,
    attribution: '© OpenStreetMap'
  } ).addTo( map );

  // GeoIP base provider marker
  if ( pLat && pLon ) {
    L.circleMarker( [ pLat, pLon ], {
      color: '#666666',
      fillColor: '#999999',
      fillOpacity: 0.5,
      radius: 8
    } ).addTo( map ).bindPopup( '🌐 Provider Location (GeoIP)' );
  }

  // Visitor's precise browser-based GPS marker
  if ( uLat && uLon ) {
    L.marker( [ uLat, uLon ] ).addTo( map )
      .bindPopup( '📍 <b>Exact Visitor Position (GPS)</b>' )
      .openPopup();
  }

  if ( pLat && uLat ) {
    var bounds = L.latLngBounds( [ [ pLat, pLon ], [ uLat, uLon ] ] );
    map.fitBounds( bounds, { padding: [20, 20] } );
  }

  setTimeout( function() {
    map.invalidateSize();
  }, 250 );
}
