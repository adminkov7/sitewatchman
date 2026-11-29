<?php
/**
 * High-precision User-Agent parsing infrastructure and crawler detection for SiteWatchman Pro.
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
 * Structural browser, hardware platform, and automated crawler analysis parser.
 *
 * Implements a unified Singleton matrix parser processing incoming HTTP_USER_AGENT
 * tokens to isolate application names, build version indices, host operating systems,
 * mobile signature flags, and identify messaging bots or malicious terminal request headers.
 *
 * @since 1.0.0
 */
class Swm7_Browser {
	/**
	 * Centralized Singleton reference coordinator caching the active class instance.
	 *
	 * @var \sitewatchman\swm7\Swm7_Browser|null
	 */
	private static $instance = null;

	/**
	 * Returns the single centralized instantiation wrapper for the browser parser.
	 *
	 * Evaluates whether the static class locator property is empty, provisions the single
	 * active parser entity, and returns the persistent execution instance.
	 *
	 * @since 1.0.0
	 * @return \sitewatchman\swm7\Swm7_Browser The active centralized user-agent parser Singleton instance.
	 */
	public static function get_instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Raw or normalized HTTP_USER_AGENT connection token string undergoing analysis.
	 *
	 * @var string
	 */
	private string $agent = '';

	/**
	 * Extracted unique title identifier matching the visitor's browser or system engine.
	 *
	 * @var string
	 */
	private string $browser_name = '';

	/**
	 * Formatted semantic version number string parsed from the client connection headers.
	 *
	 * @var string
	 */
	private string $version = '';

	/**
	 * Hardware device category or vendor architecture identifier matching the request footprint.
	 *
	 * @var string
	 */
	private string $platform = '';

	/**
	 * Operational operating system platform layout running on the visitor's machine.
	 *
	 * @var string
	 */
	private string $os = '';

	/**
	 * State parameter flagging if the incoming request stems from a mobile device environment.
	 *
	 * @var bool
	 */
	private bool $is_mobile = false;

	/**
	 * Threat and classification flag indicating if the client signature matches an automated crawler.
	 *
	 * @var bool
	 */
	private bool $is_robot = false;

	const BROWSER_UNKNOWN = 'unknown';
	const VERSION_UNKNOWN = 'unknown';

	// https://explore.microsoft.com/.
	const BROWSER_EDGE = 'Edge';
	// http://www.opera.com/.
	const BROWSER_OPERA = 'Opera';
	// http://www.opera.com/mini/.
	const BROWSER_OPERA_MINI = 'Opera Mini';
	// http://www.webtv.net/pc/.
	const BROWSER_WEBTV = 'WebTV';
	// http://www.microsoft.com/ie/.
	const BROWSER_IE = 'Internet Explorer';
	// http://en.wikipedia.org/wiki/Internet_Explorer_Mobile.
	const BROWSER_POCKET_IE = 'Pocket Internet Explorer';
	// http://www.konqueror.org/.
	const BROWSER_KONQUEROR = 'Konqueror';
	// http://www.icab.de/.
	const BROWSER_ICAB = 'iCab';
	// http://www.omnigroup.com/applications/omniweb/.
	const BROWSER_OMNIWEB = 'OmniWeb';
	// http://www.ibphoenix.com/.
	const BROWSER_FIREBIRD = 'Firebird';
	// http://www.mozilla.com/en-US/firefox/firefox.html.
	const BROWSER_FIREFOX = 'Firefox';
	// http://www.geticeweasel.org/.
	const BROWSER_ICEWEASEL = 'Iceweasel';
	// http://wiki.mozilla.org/Projects/shiretoko.
	const BROWSER_SHIRETOKO = 'Shiretoko';
	// http://www.mozilla.com/en-US/.
	const BROWSER_MOZILLA = 'Mozilla';
	// http://www.w3.org/Amaya/.
	const BROWSER_AMAYA = 'Amaya';
	// http://en.wikipedia.org/wiki/Lynx.
	const BROWSER_LYNX = 'Lynx';
	// http://apple.com.
	const BROWSER_SAFARI = 'Safari';
	// http://apple.com.
	const BROWSER_IPHONE = 'iPhone';
	// http://apple.com.
	const BROWSER_IPOD = 'iPod';
	// http://apple.com.
	const BROWSER_IPAD = 'iPad';
	// http://www.google.com/chrome.
	const BROWSER_CHROME = 'Chrome';
	// http://yandex.ru.
	const BROWSER_YANDEX = 'Yandex Browser';
	// http://www.android.com/.
	const BROWSER_ANDROID = 'Android';
	// https://en.wikipedia.org/wiki/Internet_Explorer_Mobile.
	const BROWSER_IEMOBILE = 'IEMobile';
	// http://webosose.org/.
	const BROWSER_WEB_OS = 'WebOS';
	// http://www.blackberry.com/.
	const BROWSER_BLACKBERRY = 'BlackBerry';
	// http://en.wikipedia.org/wiki/GNU_IceCat.
	const BROWSER_ICECAT = 'IceCat';
	// http://en.wikipedia.org/wiki/Web_Browser_for_S60.
	const BROWSER_NOKIA_S60 = 'Nokia S60 OSS Browser';
	// * all other WAP-based browsers on the Nokia Platform.
	const BROWSER_NOKIA = 'Nokia Browser';
	// http://explorer.msn.com/.
	const BROWSER_MSN = 'MSN Browser';
	// http://browser.netscape.com/ (DEPRECATED).
	const BROWSER_NETSCAPE_NAVIGATOR = 'Netscape Navigator';
	// http://galeon.sourceforge.net/ (DEPRECATED).
	const BROWSER_GALEON = 'Galeon';
	// http://en.wikipedia.org/wiki/NetPositive (DEPRECATED).
	const BROWSER_NETPOSITIVE = 'NetPositive';
	// http://en.wikipedia.org/wiki/History_of_Mozilla_Firefox (DEPRECATED).
	const BROWSER_PHOENIX = 'Phoenix';

	const PLATFORM_UNKNOWN     = 'unknown';
	const PLATFORM_WINDOWS     = 'Windows';
	const PLATFORM_WINDOWS_10  = 'Windows 10';
	const PLATFORM_WINDOWS_8_1 = 'Windows 8.1';
	const PLATFORM_WINDOWS_8   = 'Windows 8';
	const PLATFORM_WINDOWS_7   = 'Windows 7';
	const PLATFORM_WINDOWS_2K  = 'Windows 2K';
	const PLATFORM_WINDOWS_XP  = 'Windows XP';
	const PLATFORM_WINDOWS_98  = 'Windows 98';
	const PLATFORM_WINDOWS_95  = 'Windows 95';
	const PLATFORM_WINDOWS_CE  = 'Windows CE';
	const PLATFORM_APPLE       = 'Apple';
	const PLATFORM_LINUX       = 'Linux';
	const PLATFORM_OS2         = 'OS/2';
	const PLATFORM_BEOS        = 'BeOS';
	const PLATFORM_IPHONE      = 'iPhone';
	const PLATFORM_IPOD        = 'iPod';
	const PLATFORM_IPAD        = 'iPad';
	const PLATFORM_BLACKBERRY  = 'BlackBerry';
	const PLATFORM_NOKIA       = 'Nokia';
	const PLATFORM_FREEBSD     = 'FreeBSD';
	const PLATFORM_OPENBSD     = 'OpenBSD';
	const PLATFORM_NETBSD      = 'NetBSD';
	const PLATFORM_SUNOS       = 'SunOS';
	const PLATFORM_OPENSOLARIS = 'OpenSolaris';
	const PLATFORM_ANDROID     = 'Android';

	const OPERATING_SYSTEM_UNKNOWN  = 'unknown';
	const OPERATING_SYSTEM_WIN10    = 'Windows 10';
	const OPERATING_SYSTEM_WIN81    = 'Windows 8.1';
	const OPERATING_SYSTEM_WIN8     = 'Windows 8';
	const OPERATING_SYSTEM_WIN7     = 'Windows 7';
	const OPERATING_SYSTEM_WINVISTA = 'Windows Vista';
	const OPERATING_SYSTEM_WINXP    = 'Windows XP';
	const OPERATING_SYSTEM_LINUX    = 'Linux';
	const OPERATING_SYSTEM_MAC      = 'Macintosh';
	const OPERATING_SYSTEM_IOS      = 'iOS';
	const OPERATING_SYSTEM_ANDROID  = 'Android';

	/**
	 * Initializes the parser state and dispatches structural token evaluation routines.
	 *
	 * Triggers a complete purge of all internal property containers via reset subroutines,
	 * binds the explicit custom user-agent string if provided, and orchestrates the automatic
	 * sequence to determine browser, hardware platform, and operating system properties.
	 *
	 * @since 1.0.0
	 * @see Swm7_Browser::swm7_reset()
	 * @see Swm7_Browser::swm7_set_user_agent()
	 * @see Swm7_Browser::swm7_determine()
	 *
	 * @param string $user_agent Optional. The raw connection header string designated for isolated analysis.
	 * @return void
	 */
	public function swm7_browser_data( string $user_agent = '' ): void {
		$this->swm7_reset();
		if ( '' !== $user_agent ) {
			$this->swm7_set_user_agent( $user_agent );
		} else {
			$this->swm7_determine();
		}
	}

	/**
	 * Flushes all internal parser parameters and captures the fallback environment string.
	 *
	 * Purges active property containers by restoring default unknown constant classifications,
	 * forces mobile and crawler logical flags to a false state, and re-reads the raw non-sanitized
	 * HTTP_USER_AGENT server header values to establish a baseline string context.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public function swm7_reset(): void {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$this->agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) : '';

		$this->browser_name = self::BROWSER_UNKNOWN;
		$this->version      = self::VERSION_UNKNOWN;
		$this->platform     = self::PLATFORM_UNKNOWN;
		$this->os           = self::OPERATING_SYSTEM_UNKNOWN;
		$this->is_mobile    = false;
		$this->is_robot     = false;
	}

	/**
	 * Validates if the detected application layout matches an explicit target browser identity.
	 *
	 * Trims trailing spaces from the input string parameter and executes a strict, case-insensitive
	 * semantic string comparison against the internally active browser name property.
	 *
	 * @since 1.0.0
	 *
	 * @param string $browser_name Explicit application name string key to match against the active profile.
	 * @return bool True if the detected identity matches the target browser string parameter, false otherwise.
	 */
	public function swm7_is_browser( string $browser_name ): bool {
		return ( 0 === strcasecmp( $this->browser_name, trim( $browser_name ) ) );
	}

	/**
	 * Extracts the current active browser or engine title classification index.
	 *
	 * @since 1.0.0
	 * @return string The unique text token identifier matching class browser constants.
	 */
	public function swm7_get_browser(): string {
		return $this->browser_name;
	}

	/**
	 * Mandatorily sets and overrides the active internal browser title registration state.
	 *
	 * @since 1.0.0
	 *
	 * @param string $browser Target application naming token to save within the property register.
	 * @return string The newly committed internal browser name string payload.
	 */
	public function swm7_set_browser( string $browser ): string {
		$this->browser_name = $browser;
		return $this->browser_name;
	}

	/**
	 * Extracts the current active hardware device or vendor platform classification code.
	 *
	 * @since 1.0.0
	 * @return string The unique architecture text token matching class platform constants.
	 */
	public function swm7_get_platform(): string {
		return $this->platform;
	}

	/**
	 * Mandatorily sets and overrides the active internal hardware platform layer profile.
	 *
	 * @since 1.0.0
	 *
	 * @param string $platform Target hardware architecture name string to save within the register.
	 * @return string The newly committed internal platform designation string payload.
	 */
	public function swm7_set_platform( string $platform ): string {
		$this->platform = $platform;
		return $this->platform;
	}

	/**
	 * Extracts the cleaned semantic browser layout engine software build version notation.
	 *
	 * @since 1.0.0
	 * @return string Clean version string code containing numbers, alpha tags, and period marks.
	 */
	public function swm7_get_version(): string {
		return $this->version;
	}

	/**
	 * Mandatorily sets and overrides the active internal browser engine version index.
	 *
	 * @since 1.0.0
	 *
	 * @param string $version Target numerical software release string to save within the register.
	 * @return string The newly committed internal application version string metadata.
	 */
	public function swm7_set_version( string $version ): string {
		$this->version = $version;
		return $this->version;
	}

	/**
	 * Extracts the active operating system topology name assigned to the visitor connection.
	 *
	 * @since 1.0.0
	 * @return string The unique operating system text token matching class OS constants.
	 */
	public function swm7_get_os(): string {
		return $this->os;
	}

	/**
	 * Mandatorily sets and overrides the active internal operating system layout record.
	 *
	 * @since 1.0.0
	 *
	 * @param string $os Target core platform layout identity string to save within the register.
	 * @return string The newly committed internal operating system designation string payload.
	 */
	public function swm7_set_os( string $os ): string {
		$this->os = $os;
		return $this->os;
	}

	/**
	 * Checks whether the active client network connection stems from a mobile device environment.
	 *
	 * @since 1.0.0
	 * @return bool True if the system footprint identifies a smartphone or mobile vendor, false otherwise.
	 */
	public function swm7_is_mobile(): bool {
		return $this->is_mobile;
	}

	/**
	 * Checks whether the incoming request context is flagged as an automated search engine crawler.
	 *
	 * @since 1.0.0
	 * @return bool True if the connection matches predefined robot or scanner signatures, false otherwise.
	 */
	public function swm7_is_robot(): bool {
		return $this->is_robot;
	}

	/**
	 * Extracts the specific naming designation of the caught automated crawler profile.
	 *
	 * Evaluates the active crawler validation state and returns the saved application title constant
	 * for confirmed indexing robots, or drops actions to return an empty fallback string.
	 *
	 * @since 1.0.0
	 * @return string The unique text descriptor mapping to the robot identity constant, or an empty string.
	 */
	public function swm7_get_robot(): string {
		if ( $this->is_robot ) {
			return $this->browser_name;
		}
		return '';
	}

	/**
	 * Modifies and overrides the internal mobile device runtime state parameters.
	 *
	 * @since 1.0.0
	 *
	 * @param bool $mobile Optional. The targeting mobile environment confirmation flag token.
	 * @return bool The newly committed internal mobile state verification indicator.
	 */
	public function swm7_set_mobile( bool $mobile = true ): bool {
		$this->is_mobile = $mobile;
		return $this->is_mobile;
	}

	/**
	 * Modifies and overrides the internal automated crawler threat classification parameters.
	 *
	 * @since 1.0.0
	 *
	 * @param bool $robot Optional. The targeting automated robot environment threat indicator.
	 * @return bool The newly committed internal crawler state verification indicator.
	 */
	public function swm7_set_robot( bool $robot = true ): bool {
		$this->is_robot = $robot;
		return $this->is_robot;
	}

	/**
	 * Extracts the current raw or custom user agent token string loaded in the parser.
	 *
	 * @since 1.0.0
	 * @return string The raw HTTP_USER_AGENT connection parameter payload string.
	 */
	public function swm7_get_user_agent(): string {
		return $this->agent;
	}

	/**
	 * Registers a custom user agent string and forces immediate determination lookups.
	 *
	 * Updates the internal tracking property value container with the input text payload
	 * and immediately dispatches full boundary scan sequences to rebuild platform and browser matrices.
	 *
	 * @since 1.0.0
	 * @see Swm7_Browser::swm7_determine()
	 *
	 * @param string $agent_string The raw connection string designation to commit and analyze.
	 * @return void
	 */
	public function swm7_set_user_agent( string $agent_string ): void {
		$this->agent = $agent_string;
		$this->swm7_determine();
	}

	/**
	 * Return a human-readable summary of the detected browser data.
	 *
	 * @return string
	 */
	public function __toString(): string {
		return "Browser: {$this->browser_name}\n" .
			"Version: {$this->version}\n" .
			"Platform: {$this->platform}\n" .
			"OS: {$this->os}\n" .
			'Is Mobile: ' . ( $this->is_mobile ? 'true' : 'false' ) . "\n" .
			'Is Robot: ' . ( $this->is_robot ? 'true' : 'false' );
	}

	/**
	 * Orchestrates the full sequential suite of client connection identity evaluations.
	 *
	 * Acts as the centralized internal dispatcher, triggering structural lookup subroutines
	 * to analyze hardware device platforms, browser layout applications, and target operating systems.
	 *
	 * @since 1.0.0
	 * @protected
	 * @see Swm7_Browser::swm7_check_platforms()
	 * @see Swm7_Browser::swm7_check_browsers()
	 * @see Swm7_Browser::swm7_check_operating_systems()
	 *
	 * @return void
	 */
	protected function swm7_determine(): void {
		$this->swm7_check_platforms();
		$this->swm7_check_browsers();
		$this->swm7_check_operating_systems();
	}

	/**
	 * Scans the active user-agent context string to identify the underlying operating system topology.
	 *
	 * Executes progressive case-insensitive string lookups to match connection signatures against
	 * core platform kernels (Windows NT ranges, Linux distributions, macOS architectures, iOS frameworks,
	 * and Android runtime systems), updating the internal os designation register.
	 *
	 * @since 1.0.0
	 * @protected
	 * @return void
	 */
	protected function swm7_check_operating_systems(): void {
		if ( stripos( $this->agent, 'Windows NT 10.0' ) !== false ) {
			$this->os = self::OPERATING_SYSTEM_WIN10;
		} elseif ( stripos( $this->agent, 'Windows NT 6.3' ) !== false ) {
			$this->os = self::OPERATING_SYSTEM_WIN81;
		} elseif ( stripos( $this->agent, 'Windows NT 6.2' ) !== false ) {
			$this->os = self::OPERATING_SYSTEM_WIN8;
		} elseif ( stripos( $this->agent, 'Windows NT 6.1' ) !== false ) {
			$this->os = self::OPERATING_SYSTEM_WIN7;
		} elseif ( stripos( $this->agent, 'Windows NT 6.0' ) !== false ) {
			$this->os = self::OPERATING_SYSTEM_WINVISTA;
		} elseif ( stripos( $this->agent, 'Windows NT 5.1' ) !== false ) {
			$this->os = self::OPERATING_SYSTEM_WINXP;
		} elseif ( stripos( $this->agent, 'Linux' ) !== false ) {
			$this->os = self::OPERATING_SYSTEM_LINUX;
		} elseif ( stripos( $this->agent, 'Macintosh' ) !== false || stripos( $this->agent, 'Mac OS X' ) !== false ) {
			$this->os = self::OPERATING_SYSTEM_MAC;
		} elseif ( stripos( $this->agent, 'iPhone' ) !== false || stripos( $this->agent, 'iPad' ) !== false || stripos( $this->agent, 'iPod' ) !== false ) {
			$this->os = self::OPERATING_SYSTEM_IOS;
		} elseif ( stripos( $this->agent, 'Android' ) !== false ) {
			$this->os = self::OPERATING_SYSTEM_ANDROID;
		} else {
			$this->os = self::OPERATING_SYSTEM_UNKNOWN;
		}
	}

	/**
	 * Extracts and isolated the software build version metadata from the loaded connection string.
	 *
	 * Aborts early by returning unknown constants for unidentified hosts or verified automated bots,
	 * processes specific application delimiter signatures for unique rendering engine segments,
	 * and dispatches isolated numeric sub-tokens to the cleaning sub-engine to populate version states.
	 *
	 * @since 1.0.0
	 * @protected
	 * @see Swm7_Browser::swm7_is_robot()
	 * @see Swm7_Browser::swm7_clean_version()
	 *
	 * @return bool True if a matching browser build version is successfully isolated, false otherwise.
	 */
	protected function swm7_check_browser_version(): bool {
		if ( self::BROWSER_UNKNOWN === $this->browser_name ) {
			$this->version = self::VERSION_UNKNOWN;
			return false;
		}

		if ( true === $this->swm7_is_robot() ) {
			$this->version = self::VERSION_UNKNOWN;
			return true;
		}

		if ( self::BROWSER_OPERA === $this->browser_name ) {
			$search_str  = false !== stripos( $this->agent, 'opr/' ) ? 'opr/' : 'opera/';
			$version_str = stristr( $this->agent, $search_str );
			if ( false !== $version_str ) {
				$this->version = $this->swm7_clean_version( (string) $version_str );
				return true;
			}
		}

		if ( self::BROWSER_IE === $this->browser_name ) {
			$search_str  = false !== stripos( $this->agent, 'trident/' ) ? 'rv:' : 'msie ';
			$version_str = stristr( $this->agent, $search_str );
			if ( false !== $version_str ) {
				$this->version = $this->swm7_clean_version( (string) $version_str );
				return true;
			}
		}

		if ( in_array( $this->browser_name, array( self::BROWSER_FIREFOX, self::BROWSER_CHROME, self::BROWSER_SAFARI, self::BROWSER_EDGE ), true ) ) {
			$version_str = stristr( $this->agent, $this->browser_name );
			if ( false === $version_str && self::BROWSER_EDGE === $this->browser_name ) {
				$version_str = stristr( $this->agent, 'edg/' );
			}
			if ( false === $version_str && self::BROWSER_YANDEX === $this->browser_name ) {
				$version_str = stristr( $this->agent, 'yabrowser/' );
			}
			if ( false !== $version_str ) {
				$this->version = $this->swm7_clean_version( (string) $version_str );
				return true;
			}
		}

		$this->version = self::VERSION_UNKNOWN;
		return false;
	}

	/**
	 * Executes multi-tier signature mapping to classify application layout names and automated crawlers.
	 *
	 * Implements a cascading evaluation matrix: isolates user browser engines, checks explicit social
	 * or messenger gateway whitelist structures to prevent false positives, applies regex matrices to capture
	 * SEO spiders and volumetric crawlers, flags suspicious or empty terminal headers as malicious scripts,
	 * and commits the verified identity pattern to the browser register.
	 *
	 * @since 1.0.0
	 * @protected
	 * @see Swm7_Browser::swm7_set_robot()
	 *
	 * @return bool True if a matching application profile, messaging gateway, or crawler bot is identified, false otherwise.
	 */
	protected function swm7_check_browsers(): bool {

		// 1. СНАЧАЛА ПРОВЕРЯЕМ СТАНДАРТНЫЕ БРАУЗЕРЫ ПОЛЬЗОВАТЕЛЕЙ (Исключает ложное определение Android как бота)

		// Yandex Browser (Построен на Chromium, проверяется перед чистым Chrome).
		if ( stripos( $this->agent, 'yabrowser' ) !== false ) {
			$this->browser_name = self::BROWSER_YANDEX;
			return true;
		}

		// Microsoft Edge (Построен на Chromium, содержит токены Chrome/Safari).
		if ( stripos( $this->agent, 'edg' ) !== false || stripos( $this->agent, 'edge' ) !== false ) {
			$this->browser_name = self::BROWSER_EDGE;
			return true;
		}

		// Opera (Построен на Chromium, содержит токены Chrome/Safari).
		if ( false !== stripos( $this->agent, 'opera' ) || false !== stripos( $this->agent, 'opr/' ) ) {
			$this->browser_name = self::BROWSER_OPERA;
			return true;
		}

		// Legacy Internet Explorer и Pocket IE.
		if ( stripos( $this->agent, 'msie' ) !== false || stripos( $this->agent, 'trident/' ) !== false ) {
			if ( stripos( $this->agent, 'iemobile' ) !== false ) {
				$this->browser_name = self::BROWSER_POCKET_IE;
			} else {
				$this->browser_name = self::BROWSER_IE;
			}
			return true;
		}

		if ( stripos( $this->agent, 'konqueror' ) !== false ) {
			$this->browser_name = self::BROWSER_KONQUEROR;
			return true;
		}

		if ( stripos( $this->agent, 'netscape' ) !== false ) {
			$this->browser_name = self::BROWSER_NETSCAPE_NAVIGATOR;
			return true;
		}

		// Pure Firefox (Не маскируется под движки Chrome/Safari).
		if ( stripos( $this->agent, 'firefox' ) !== false ) {
			$this->browser_name = self::BROWSER_FIREFOX;
			return true;
		}

		// Pure Google Chrome (Содержит токен Safari, но не содержит Edge/Opera/Yandex).
		if ( stripos( $this->agent, 'chrome' ) !== false ) {
			$this->browser_name = self::BROWSER_CHROME;
			return true;
		}

		// Pure Apple Safari (Содержит токен Safari, но строго не имеет токенов Chromium).
		if ( stripos( $this->agent, 'safari' ) !== false ) {
			$this->browser_name = self::BROWSER_SAFARI;
			return true;
		}

		// 2. ИСКЛЮЧЕНИЯ ДЛЯ СЛУЖЕБНЫХ БОТОВ: Явные сигнатуры соцсетей, мессенджеров и парсеров.
		$exceptions = array(
			'vkshare'             => 'VKBot',
			'yahoo'               => 'Yahoo! Slurp',
			'mail.ru'             => 'MailRuBot',
			'rambler'             => 'RamblerBot',
			'google-lens'         => 'GoogleLens',
			'pinterest'           => 'PinterestBot',
			'facebookexternalhit' => 'FacebookBot',
			'meta-external'       => 'MetaBot',
			'telegrambot'         => 'TelegramBot',
			'whatsapp'            => 'WhatsAppBot',
			'viber'               => 'ViberBot',
			'skype'               => 'SkypeBot',
			'cms'                 => 'CMSBot',
			'security'            => 'SecurityBot',
			'auditor'             => 'AuditBot',
			'curl'                => 'CurlRequest',
			'postman'             => 'PostmanRequest',
		);

		foreach ( $exceptions as $signature => $clean_name ) {
			if ( false !== stripos( $this->agent, $signature ) ) {
				$this->browser_name = $clean_name;
				$this->swm7_set_robot( true );
				return true;
			}
		}

		// 3. АВТОМАТИЧЕСКОЕ ОПРЕДЕЛЕНИЕ ОСТАЛЬНЫХ РОБОТОВ, SEO-ПАУКОВ И СКАНЕРОВ.
		if ( preg_match( '/(bot|crawl|spider|slurp|ahrefs|semrush|mj12|dotbot|petalbot|\+http)/i', $this->agent ) ) {
			// Безопасно извлекаем слово, оканчивающееся на 'bot'.
			if ( preg_match( '/(?:\b|[^a-z0-9])([a-z0-9_-]+bot)/i', $this->agent, $matches ) && isset( $matches[1] ) ) {
				$this->browser_name = ucfirst( $matches[1] );
			} elseif ( preg_match( '/([a-zA-Z0-9_-]+)\/(?:\d)/', $this->agent, $generic_matches ) && isset( $generic_matches[1] ) ) {
				// Фолбэк для сложных User-Agent.
				$this->browser_name = ucfirst( $generic_matches[1] );
			} else {
				$this->browser_name = 'CrawlerBot';
			}
			$this->swm7_set_robot( true );
			return true;
		}

		// 4. ПОДОЗРИТЕЛЬНЫЕ ИЛИ ПУСТЫЕ USER-AGENT (Часто используются хакерскими скриптами).
		if ( empty( trim( $this->agent ) ) || strlen( $this->agent ) < 15 ) {
			$this->browser_name = 'UnknownScript';
			$this->swm7_set_robot( true );
			return true;
		}

		$this->browser_name = self::BROWSER_UNKNOWN;
		return false;
	}

	/**
	 * Analyzes the user-agent stream to determine hardware architecture patterns and vendor platforms.
	 *
	 * Scans for specific mobile device infrastructure footprints, forces internal mobile state flags
	 * to true upon capturing smartphone or tablet signatures, falls back to evaluate desktop hardware layouts
	 * (including full Windows NT version sequences, Apple Macintosh layouts, and Linux kernels),
	 * and registers the validated platform classification.
	 *
	 * @since 1.0.0
	 * @protected
	 * @see Swm7_Browser::swm7_set_mobile()
	 * @return void
	 */
	protected function swm7_check_platforms(): void {
		if ( stripos( $this->agent, 'iPad' ) !== false ) {
			$this->platform = self::PLATFORM_IPAD;
			$this->swm7_set_mobile( true );
		} elseif ( stripos( $this->agent, 'iPod' ) !== false ) {
			$this->platform = self::PLATFORM_IPOD;
			$this->swm7_set_mobile( true );
		} elseif ( stripos( $this->agent, 'iPhone' ) !== false ) {
			$this->platform = self::PLATFORM_IPHONE;
			$this->swm7_set_mobile( true );
		} elseif ( stripos( $this->agent, 'Android' ) !== false ) {
			$this->platform = self::PLATFORM_ANDROID;
			$this->swm7_set_mobile( true );
		} elseif ( stripos( $this->agent, 'BlackBerry' ) !== false ) {
			$this->platform = self::PLATFORM_BLACKBERRY;
			$this->swm7_set_mobile( true );
		} elseif ( stripos( $this->agent, 'Nokia' ) !== false ) {
			$this->platform = self::PLATFORM_NOKIA;
			$this->swm7_set_mobile( true );
		} elseif ( stripos( $this->agent, 'Windows' ) !== false ) {
			$this->swm7_set_mobile( false );

			if ( stripos( $this->agent, 'Windows NT 10.0' ) !== false ) {
				$this->platform = self::PLATFORM_WINDOWS_10;
			} elseif ( stripos( $this->agent, 'Windows NT 6.3' ) !== false ) {
				$this->platform = self::PLATFORM_WINDOWS_8_1;
			} elseif ( stripos( $this->agent, 'Windows NT 6.2' ) !== false ) {
				$this->platform = self::PLATFORM_WINDOWS_8;
			} elseif ( stripos( $this->agent, 'Windows NT 6.1' ) !== false ) {
				$this->platform = self::PLATFORM_WINDOWS_7;
			} elseif ( stripos( $this->agent, 'Windows NT 5.1' ) !== false ) {
				$this->platform = self::PLATFORM_WINDOWS_XP;
			} elseif ( stripos( $this->agent, 'Windows CE' ) !== false ) {
				$this->platform = self::PLATFORM_WINDOWS_CE;
			} else {
				$this->platform = self::PLATFORM_WINDOWS;
			}
		} elseif ( stripos( $this->agent, 'Macintosh' ) !== false || stripos( $this->agent, 'Mac OS X' ) !== false ) {
			$this->platform = self::PLATFORM_APPLE;
			$this->swm7_set_mobile( false );
		} elseif ( stripos( $this->agent, 'Linux' ) !== false ) {
			$this->platform = self::PLATFORM_LINUX;
			$this->swm7_set_mobile( false );
		} else {
			$this->platform = self::PLATFORM_UNKNOWN;
		}
	}

	/**
	 * Sanitizes, tokenizes, and normalizes the raw browser version metadata.
	 *
	 * Substitutes character structural delimiters with standardized hyphens, parses the sequence
	 * to isolate the initial numeric segment, extracts major and minor revision tokens down to
	 * a clean double-decimal configuration threshold, and falls back to an unknown constant on mismatch.
	 *
	 * @since 1.0.0
	 * @protected
	 *
	 * @param string $version_string The raw version layout substring extracted from connection parameters.
	 * @return string High-integrity, clean version numbering string formatted for log storage.
	 */
	protected function swm7_clean_version( string $version_string ): string {
		// Remove the browser name and keep only the version part.
		$version_string = str_replace( array( '/', ' ', ';', ')', 'rv:' ), '-', $version_string );
		$parts          = explode( '-', $version_string );

		foreach ( $parts as $part ) {
			$part = trim( $part );
			// We are looking for the first fragment that starts with a digit.
			if ( '' !== $part && is_numeric( substr( $part, 0, 1 ) ) ) {
				$sub_parts = explode( '.', $part );
				if ( isset( $sub_parts[0], $sub_parts[1] ) ) {
					return $sub_parts[0] . '.' . $sub_parts[1];
				}
				return $part;
			}
		}

		return self::VERSION_UNKNOWN;
	}
}
