/**
 * Description: Used to create a console in the modal window.
 *
 * @author      Oleg Klenitsky <klenitskiy.oleg@mail.ru>
 * @version     1.0.0
 * @license     GPLv2 or later
 */

var queries      = [];
var counter      = 0;
var historyIndex = 0;

/**
 * Initializes the terminal command-line interface infrastructure and manages session authorization lifecycles.
 *
 * Checks for the presence of the terminal DOM element anchor, injects the workspace wrapper tree,
 * handles password input subroutines alongside real-time credential validation requests, and conditionally
 * mounts or unmounts keyboard event triggers depending on session verification metrics. Additionally, registers
 * automated cleanup hooks to flush active states upon panel exit and hooks click behaviors to focus terminal elements.
 *
 * @since 1.0.0
 * @see swm7_post
 * @see swm7_about
 * @see swm7_doPrompt
 * @see swm7_keyup
 * @see swm7_keydown
 * @see swm7_getXmlHttp
 *
 * @return {void}
 */
function swm7_console() {
	// 🛡️ We check whether the target console container actually exists on the page.
	var consoleContainer = document.getElementById( 'swm7_console' );
	if ( ! consoleContainer ) {
		// No container (secret key is empty) — exit without F12 errors.
		return;
	}

	// If the container exists, we create a shell and mount it.
	var shell = document.createElement( "div" );
	shell.id  = 'shell';
	consoleContainer.appendChild( shell );

	// We check whether the console is currently protected by a password input form.
	var authScreen = document.getElementById( 'swm-console-auth-screen' );

	if ( authScreen && authScreen.style.display !== 'none' ) {
		// The session has not yet been activated. The console is asleep; awaiting entry of the secret key.
		var activateBtn = document.getElementById( 'swm7_console_activate_btn' );
		var passInput   = document.getElementById( 'swm7_console_pass_input' );
		var errorDiv    = document.getElementById( 'swm-auth-error-msg' );

		if ( activateBtn && passInput ) {
			// We are focusing on the password input field for the administrator's convenience.
			passInput.focus();

			// Handling the Enter key press in the password field
			passInput.addEventListener( 'keydown', function( e ) {
				if ( e.keyCode === 13 ) {
					e.preventDefault();
					activateBtn.click();
				}
			});

			// Click the activation button.
			activateBtn.onclick = function() {
				var passwordValue = passInput.value.trim();
				if ( passwordValue.length === 0 ) {
					errorDiv.textContent = 'Please enter the key.';
					return;
				}

				activateBtn.disabled = true;
				errorDiv.textContent = 'Check...';

				// Sending a request to verify the session password.
				var authRequest = 'action=swm7_console_login&password=' + encodeURIComponent( passwordValue );

				swm7_post( authRequest, function( data ) {
					activateBtn.disabled = false;
					try {
						var response = JSON.parse( data.responseText );
						if ( response.success ) {
							const screws = document.querySelectorAll('.popup-body img');
							screws.forEach(img => {
							    img.style.visibility = 'visible';
							});
							// Successful login. Hiding the lock screen and opening the working console.
							authScreen.style.display = 'none';
							document.getElementById( 'swm7_console_area' ).style.display = 'block';
							document.getElementById( 'swm-console-footer-tip' ).textContent = 'Use: "?" for help menu';

							// Launch the standard console prompt.
							swm7_about();
							swm7_doPrompt();

							// 🛡️ Redirecting button listeners after successful login
							window.addEventListener( "keyup", swm7_keyup );
							window.addEventListener( "keydown", swm7_keydown );
						} else {
							// The backend rejected the password.
							errorDiv.textContent = response.data || 'Invalid console secret key.';
							passInput.value = '';
							passInput.focus();
						}
					} catch( e ) {
						errorDiv.textContent = 'Error processing server response.';
					}
				});
			};
		}
	} else {
		// The session was already active (e.g., reopening the popup during the session).
		// Launch the console immediately in standard mode.
		swm7_about();
		swm7_doPrompt();

		// 🛡️ Bringing listeners back for repeat window openings.
		window.addEventListener( "keyup", swm7_keyup );
		window.addEventListener( "keydown", swm7_keydown );
	}

	// 🔒 === Auto-exit on clicking the 'X' ===
	var popupWrapper = consoleContainer.closest('.win-popup');
	if ( popupWrapper ) {
		var closeBtn = popupWrapper.querySelector('.btn-close');
		if ( closeBtn ) {
			closeBtn.addEventListener('click', function() {
				var logoutRequest = 'action=swm7_reload';
				var xmlhttp = swm7_getXmlHttp();
				xmlhttp.open( 'POST', swm7Settings.ajaxurl, true );
				xmlhttp.setRequestHeader( 'Content-Type', 'application/x-www-form-urlencoded' );
				var nonceParam = 'nonce=' + encodeURIComponent( swm7Settings.nonce );
				xmlhttp.send( logoutRequest + '&' + nonceParam );
			});
		}
	}

	// listen for clicks on the shell.
	shell.addEventListener(
		"click",
		function() {
			var input_id = 'input_console' + String( counter );
			var input    = document.getElementById( input_id );
			if ( input ) {
				input.focus();
			}
		}
	);
}

/**
 * Handles keyboard keyup event loops to navigate the persistent console command history array.
 *
 * Intercepts up and down directional arrow keystrokes, tracks cyclical pointer indices across
 * historical execution query arrays, extracts previous payload strings, injects them into the
 * active terminal input buffer, and maintains navigation index boundaries to suppress negative underflows.
 *
 * @since 1.0.0
 *
 * @param {KeyboardEvent} e The native browser keyboard infrastructure capture event.
 * @return {void}
 */
function swm7_keyup(e) {
	var key      = e.charCode ? e.charCode : e.keyCode ? e.keyCode : 0;
	var input_id = 'input_console' + String( counter );
	var input    = document.getElementById( input_id );

	switch (key) {
		case 38: // up.
			var lastQuery = queries[historyIndex];
			if (typeof lastQuery != "undefined") {
				historyIndex--;
				input.value = lastQuery;
				input.focus();
			}
			// no negative history allowed.
			if (historyIndex < 0) {
				historyIndex = 0;
			}
		break;
		case 40: // down.
			var nextQuery = queries[historyIndex + 1];
			if (typeof nextQuery != "undefined") {
				historyIndex++;
				input.value = nextQuery;
				input.focus();
			} else {
				// put it at the end.
				historyIndex = queries.length - 1;
				input.value  = "";
			}
		break;
	}
}

/**
 * Intercepts low-level keyboard keydown triggers to handle operational control flags and autocomplete actions.
 *
 * Traps the Tab key event loop to inhibit default layout navigation, registers the active text buffer string
 * into the cyclical history array, and dispatches a synchronous autocomplete lookup request via remote server-side
 * token pipelines. Parses matching identifiers, formats output into uniform text-aligned columns, outputs candidate
 * lists, and suppresses default scroll actions for vertical arrow vectors.
 *
 * @since 1.0.0
 * @see swm7_post
 * @see swm7_buffer_to_longest
 * @see swm7_print
 * @see swm7_doPrompt
 *
 * @param {KeyboardEvent} e The native browser keyboard infrastructure capture event.
 * @return {void}
 */
function swm7_keydown(e) {
	var key      = e.charCode ? e.charCode : e.keyCode ? e.keyCode : 0;
	var input_id = 'input_console' + String( counter );
	var input    = document.getElementById( input_id );

	switch (key) {
		case 9: // tab.
			e.preventDefault();
			// save in history and handle accordingly.
			historyIndex          = queries.length;
			queries[historyIndex] = input.value;

			if (input.value.length !== 0) {
				request = 'action=swm7_complete&partial=' + encodeURIComponent( input.value );

				swm7_post(
					request,
					function(data){
						if ( '[]' !== data.responseText && 200 === data.status ) {
							var responseText = JSON.parse( data.responseText );
							// print 2-column listing of array values.
							swm7_buffer_to_longest( responseText );
							var responseText_length = responseText.length;
							while (responseText_length > 0) {
								var line = responseText.splice( 0,2 );
								swm7_print( line.join( " " ) );
								responseText_length = responseText.length;
							}
						} else if ( data.status > 200 ) {
							swm7_print( 'Error(' + data.status + '): ' + data.statusText );
						} else if ('[]' === data.responseText ) {
							swm7_print( 'Error: not found...' );
						}
						swm7_doPrompt();
					}
				);
			}
			break;
		case 38: // up arrow.
		case 40: // down arrow.
			e.preventDefault();
			break;
	}
}

/**
 * Generates and appends a new interactive terminal row configuration into the workspace shell container.
 *
 * Increments the global terminal statement lifecycle counter, instantiates unified structural DOM nodes
 * mapping localized shell prompts and layout forms, injects current input attributes, and shifts focus
 * parameters to the freshly deployed text input. Implements the submission interceptor matrix to evaluate
 * explicit terminal control macros ('clear', 'help', 'reload') or dispatch raw text streams directly
 * to remote execution pipelines.
 *
 * @since 1.0.0
 * @see swm7_clear
 * @see swm7_print
 * @see swm7_post
 *
 * @param {string} [prompt] Optional. Custom textual string prefix indicating the prompt marker (defaults to '>').
 * @return {void}
 */
function swm7_doPrompt(prompt) {
	counter++;

	// default prompt to > unless passed in as argument.
	prompt = (prompt) ? prompt : '>';

	var shell = document.getElementById( 'shell' );

	// append prompt to shell.
	var row       = document.createElement( "div" );
	row.className = 'row';
	row.id        = counter;
	row.innerHTML = "<span>" + prompt + "</span>";
	row.setAttribute("style", 'display:flex;width:100%;');

	var form = document.createElement( "form" );
	form.setAttribute("style", 'width:100%;');

	var input       = document.createElement( "input" );
	input.className = 'current';
	input.id        = 'input_console' + counter;
	input.type      = 'text';

	form.appendChild( input );
	row.appendChild( form );
	shell.appendChild( row );

	// set focus input.
	input.focus();

	/**
	 * Listen for key presses (submit).
	 *
	 * @param object $e Name of e-event.
	 */
	form.onsubmit = function(e) {

		e.preventDefault();

		// save in history and handle accordingly.
		historyIndex          = queries.length;
		queries[historyIndex] = input.value;

		switch (input.value) {
			case 'clear': case 'c':
					swm7_clear();
				break;
			case 'help': case '?':
					swm7_print(
						"\n" +
						"Use ↑ or ↓ to display the history of previously entered commands.\n" +
						"\n" +
						"Special Commands:\n" +
						"  clear  (c) = clears the console output.\n" +
						"  reload (r) = flushes all variables and partial statements.\n" +
						"\n" +
						"Use single quotes in parameters (for example): get_option('prm');\n\n" +
						"You cannot correctly enter the function name ?\n" +
						"  Enter the first part of the function name and press the tab key.\n" +
						"\n" +
						"How quickly, to look at the environment of execution PHP ?\n" +
						"  Just enter the phpinfo(); command in this console."
					);
					swm7_doPrompt();
				break;
			case 'reload': case 'r':
					request = 'query=' + encodeURIComponent( input.value ) + '&action=swm7_reload';
					swm7_post(
						request,
						function(data){
							responseText = JSON.parse( data.responseText );
							swm7_print( JSON.stringify( responseText.output ).replace( /"/g, '' ) );
							swm7_doPrompt();
						}
					);
				break;
			default:
				if (input.value.length !== 0) {
					request = 'query=' + encodeURIComponent( input.value ) + '&action=swm7_query';
					swm7_post(
						request,
						function(data){
							if ( data.responseText && 200 === data.status ) {
								try {
									responseText = JSON.parse( data.responseText );
									if ( responseText.rval && ! responseText.output) {
										swm7_print( responseText.rval );
									} else if ( responseText.output && ! responseText.rval) {
										swm7_print( responseText.output );
									} else if ( responseText.output && responseText.rval ) {
										swm7_print( responseText.output );
									} else if ( responseText.error ) {
										swm7_print( 'Error: ' + JSON.stringify( responseText.error ).split(',')[0] );
									}
								} catch(e) {
									swm7_print( 'Error: invalid command.' );
								}
							} else if ( data.status > 200 ) {
								swm7_print( 'Error(' + data.status + '): ' + data.statusText );
							} else {
								swm7_print( 'Error: not found...' );
							}
							swm7_doPrompt();
						}
					);
				}
		}
	}
}

/**
 * Executes a protected asynchronous HTTP POST transaction with automated security token insertion.
 *
 * Establishes an unbuffered XMLHTTP server pipeline to communicate with the WordPress AJAX infrastructure,
 * automatically extracts cryptographically localized nonce keys from active configuration settings arrays,
 * injects tracking hashes into the parameter string, and validates operational status codes prior to triggering
 * structural data callback workflows.
 *
 * @since 1.0.0
 * @see swm7_getXmlHttp
 * @see swm7_print
 * @see swm7_doPrompt
 *
 * @param {string}   data     The encoded parameter string containing structural tracking properties and actions.
 * @param {Function} callback The response handler routine invoked upon successful transaction deployment.
 * @return {void}
 */
function swm7_post(data, callback) {
	var xmlhttp = swm7_getXmlHttp();

	// ⚡ We use the address we passed through PHP.
	xmlhttp.open( 'POST', swm7Settings.ajaxurl, true );
	xmlhttp.setRequestHeader( 'Content-Type', 'application/x-www-form-urlencoded' );

	// 🛡️ We attach a protective nonce key to the parameter string being sent.
	var nonceParam = 'nonce=' + encodeURIComponent( swm7Settings.nonce );

	if (data && data.length > 0) {
		data = data + '&' + nonceParam;
	} else {
		data = nonceParam;
	}

	xmlhttp.onreadystatechange = function() {
		if (xmlhttp.readyState == 4) {
			if (xmlhttp.status >= 200 && xmlhttp.status < 300) {
				callback( xmlhttp );
			} else {
				//Display an error if the server responds with code 400, 403, or 500.
				swm7_print( 'Status(' + xmlhttp.status + '): Connection error or access denied.' );
				swm7_doPrompt();
			}
		}
	};
	xmlhttp.send( data );
}
/**
 * Instantiates a cross-browser XMLHTTP transport object to facilitate asynchronous data transfers.
 *
 * Implements a multi-tier fallback architecture that probes legacy ActiveX execution contexts
 * before resolving to modern XMLHttpRequest standards, ensuring cross-platform stability across
 * different historical browser layout engines.
 *
 * @since 1.0.0
 *
 * @return {XMLHttpRequest|ActiveXObject|boolean} The initialized network request handler instance, or false on environment failure.
 */
function swm7_getXmlHttp() {
	var xmlhttp;
	try {
		xmlhttp = new ActiveXObject( 'Msxml2.XMLHTTP' );
	} catch (e) {
		try {
			xmlhttp = new ActiveXObject( 'Microsoft.XMLHTTP' );
		} catch (E) {
			xmlhttp = false;
		}
	}
	if ( ! xmlhttp && typeof XMLHttpRequest != 'undefined') {
		xmlhttp = new XMLHttpRequest();
	}
	return xmlhttp;
}

/**
 * Purges the visual terminal execution space and resets the layout to a pristine baseline state.
 *
 * Iterates through the collection of active row nodes within the console shell wrapper using prototype arrays,
 * flushes internal structural HTML code elements while preserving core baseline layout definitions, resets
 * the operational command lifecycle counter, and redeploys the fresh application environment welcome markers.
 *
 * @since 1.0.0
 * @see swm7_about
 * @see swm7_doPrompt
 *
 * @return {void}
 */
function swm7_clear() {
	child = Array.prototype.filter.call(
		header.parentNode.children,
		function(child){
			child.innerHTML = '';
			return child !== header;
		}
	);
	counter = 0;
	swm7_about();
	swm7_doPrompt();
}

/**
 * Injects the core software introduction header banner into the active console terminal view.
 *
 * Dynamically instantiates a structural layout block element, applies global identity
 * parameter properties, populates the nodes with localized description text, and appends
 * the newly compiled descriptor straight into the active execution container tree.
 *
 * @since 1.0.0
 *
 * @return {void}
 */
function swm7_about() {
	header           = document.createElement( "div" );
	header.id        = 'header';
	header.innerHTML = 'Console execute PHP and WordPress functions.';
	shell.appendChild( header );
}

/**
 * Renders raw string payloads or parsed execution output streams onto the console terminal interface.
 *
 * Checks for explicit environment commands such as `phpinfo();` to execute structural regex passes that
 * dynamically realign hardcoded inline CSS rules, overwrite widths, and assign custom responsive classes
 * to handle legacy tables inside modern sandboxed windows. For standard outputs, encapsulates raw code blocks
 * into preformatted semantic HTML blocks to prevent layout rendering breaks.
 *
 * @since 1.0.0
 *
 * @param {string} string The unescaped textual data matrix or raw HTML response snippet destined for terminal output.
 * @return {void}
 */
function swm7_print(string) {
	// Using textContent() escapes HTML to output visible tags.
	var result   = document.createElement( "div" );
	var input_id = 'input_console' + String( counter );
	var input    = document.getElementById( input_id );

	if (input.value == 'phpinfo();') {

		// replace substr in style for php 7.0.
		str1   = 'td, th {border: 1px solid #666; font-size: 75%; vertical-align: baseline; padding: 4px 5px;}';
		str2_1 = '.swm7_td_e {border: 1px solid black;white-space:pre-line;background-color:#ccccff;font-weight:bold;color:#000000;word-wrap:break-word;width:25%;}';
		str2_2 = '.swm7_td_v {border: 1px solid black;white-space:pre-line;background-color:#cccccc;color:#000000;word-wrap:break-word;width:75%;}';
		str2   = str2_1 + '\n' + str2_2;
		string = string.replace( str1, str2	);

		str1   = 'a:link {color: #009; text-decoration: none; background-color: #fff;}';
		string = string.replace( str1, '' );

		str1   = 'table {border-collapse: collapse; border: 0; width: 934px; box-shadow: 1px 2px 3px #ccc;}';
		str2   = 'table {border-collapse: collapse; border: 0; width: 600px; box-shadow: 1px 2px 3px #ccc;}';
		string = string.replace( str1, str2 );

		// replace substr in body.
		string = string.replace( /<table>/g, '<table style="width:600px;">' );

		// replace substr in style for php 5.2.
		str1   = 'td, th { border: 1px solid #000000; font-size: 75%; vertical-align: baseline;}';
		str2_1 = '.swm7_td_e {border: 1px solid black;white-space:pre-line;background-color:#ccccff;font-weight:bold;color:#000000;word-wrap:break-word;width:25%;}';
		str2_2 = '.swm7_td_v {border: 1px solid black;white-space:pre-line;background-color:#cccccc;color:#000000;word-wrap:break-word;width:75%;}';
		str2   = str2_1 + '\n' + str2_2;
		string = string.replace( str1, str2 );

		str1   = 'a:link {color: #000099; text-decoration: none; background-color: #ffffff;}';
		string = string.replace( str1, '' );

		// replace substr in body.
		string = string.replace( /<td>/g, '<td style="color:#000000;>"' );
		string = string.replace( /<td class="e">/g, '<td class="swm7_td_e">' );
		string = string.replace( /<td class="v">/g, '<td class="swm7_td_v">' );
		string = string.replace( /<th>/g, '<th style="border: 1px solid #000000;">' );
		string = string.replace( /<p>/g, '<p style="width:600px;white-space:pre-line;margin:0;color:#000000;">' );
		string = string.replace( /<h1>/g, '<h1 style="color:white;">' );
		string = string.replace( /<h2>/g, '<h2 style="color:white;">' );

		result.innerHTML = '<br>' + string;
	} else {
		result.innerHTML = '<pre>' + string + '</pre>';
	}
	result.className = 'result';
	shell.appendChild( result );
}

/**
 * Normalizes an array of function candidate names by padding elements to match the length of the longest string.
 *
 * Scans the incoming array of string elements to determine maximum length dimensions, and processes
 * a secondary iteration loop to pad shorter strings with space characters, ensuring proper alignment
 * inside multi-column terminal autocomplete views.
 *
 * @since 1.0.0
 * @see swm7_pad
 *
 * @param {string[]} array An array of autocomplete identifier candidates.
 * @return {string[]} The text-padded array matrix ready for multi-column terminal formatting.
 */
function swm7_buffer_to_longest( array ) {
	var longest  = array[0].length;
	array_length = array.length;
	for (var i = 1; i < array_length; i++) {
		if (array[i].length > longest) {
			longest = array[i].length;
		}
	};
	array_length = array.length;
	for (var i = 0; i < array_length; i++) {
		array[i] = swm7_pad( array[i], longest );
	};
	return array;
}

/**
 * Appends space padding characters to a target string until it reaches the specified length boundary.
 *
 * Implements a processing loop that tracks the current character length of the string,
 * injecting trailing whitespaces until the structural width requirement is met to ensure
 * aligned terminal output column metrics.
 *
 * @since 1.0.0
 *
 * @param {string} string The raw candidate identifier string to be padded.
 * @param {number} length The target maximum character length threshold used as the alignment ceiling.
 * @return {string} The text-aligned padded string sequence.
 */
function swm7_pad( string, length ) {
	string_length = string.length;
	while (string_length < length) {
		string        = string + " ";
		string_length = string.length;
	}
	return string;
}
