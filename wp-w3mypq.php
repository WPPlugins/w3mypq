<?php
/**
 * Plugin Name: w3mypq
 * Plugin URI: http://www.axew3.com/w3
 * Description: Post-quantum encryption, decryption, ML-KEM, AES-GCM, ML-DSA, file sharing, keys vault, and WordPress shield.
 * Version: 3.2.6
 * Author: axewww
 * Author URI: http://www.axew3.com
 * License: GPLv2 or later
 * Text Domain: w3mypq

=====================================================================================

Copyright (C) 2026 - axew3.com

=====================================================================================
 */
// Security

defined( 'ABSPATH' ) or die( 'Forbidden' );

if ( !function_exists( 'add_action' ) ) die( 'Hi there.' );


  if ( ! defined( 'W3MYPQ_PLUGIN_FILE' ) ) {
    define( 'W3MYPQ_PLUGIN_FILE', __FILE__ );
   }
  if ( ! defined( 'W3MYPQ_PLUGIN_DIR' ) ) {
    define( 'W3MYPQ_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
   }
  if ( ! defined( 'W3MYPQ_PLUGIN_URL' ) ) {
    define( 'W3MYPQ_PLUGIN_URL', plugin_dir_url( __FILE__ ) );
   }

class W3MYPQ_Handler {

    private $plugin_dir;
    private $version = '3';
    private $w3mypq_opt;
    private $w3mypq_opt_shield;

    public function __construct() {

        // Register the hooks
        add_action( 'rest_api_init', array( $this, 'w3mypq_register_key_endpoint' ) );
        add_shortcode( 'w3mypq_short', array( $this, 'w3mypq_getBody_short' ) );

        add_action( 'show_user_profile', array( $this, 'w3mypq_display_profile_key_field' ) );
        add_action( 'edit_user_profile', array( $this, 'w3mypq_display_profile_key_field' ) );

        add_action( 'wp_enqueue_scripts', array( $this, 'w3mypq_load_scripts' ) );
        add_action( 'wp_enqueue_scripts', array( $this, 'w3mypq_enqueue_style' ) );
        add_action( 'wp_enqueue_scripts', array( $this, 'enqueue_w3mypq_footer_script' ) );

        // CRON Hook Registration (Scheduling moved to activation hook)
        add_action( 'w3mypq_cleanup_hook', array( $this, 'w3mypq_purge_old_files' ) );

        add_filter( 'upload_mimes', array( $this, 'w3mypq_allow_custom_uploads' ) );
        add_action( 'admin_menu', array( $this, 'w3mypq_add_settings_page' ) );
        add_action( 'admin_init', array( $this, 'w3mypq_register_settings' ) );
        add_action( 'admin_post_w3mypq_execute_vault_purge', array( $this, 'w3mypq_handle_vault_purge_action' ) );
        add_action( 'user_profile_update_errors', array( $this, 'w3mypq_validate_and_save_profile_keys' ), 10, 3 );

        add_action( 'send_headers', array( $this, 'w3mypq_inject_defensive_http_headers' ) );

        $this->w3mypq_opt = (!empty( get_option('w3mypq_options') )) ? get_option('w3mypq_options') : array();

        // Server Shield logic

        // See    Server shield - ONLY - code START    section more below

        add_action('admin_menu', array($this, 'w3mypq_register_server_shield_page'));
        add_action('admin_footer', array($this, 'w3mypq_inject_admin_shield_modal_assets'));

        $this->w3mypq_opt_shield = (!empty( get_option('w3mypq_server_shield') )) ? get_option('w3mypq_server_shield') : array();

       if ( ! empty($this->w3mypq_opt_shield['shield_active']) && is_admin() ){
        add_action('plugins_loaded', array($this, 'w3mypq_server_shield_interceptor'), 1);
        add_action('plugins_loaded', array( $this, 'w3mypq_global_firewall_shield'));
       }

        // Server shield END

    }

   function w3mypq_allow_custom_uploads( $mimes ) {
    // Add custom extension so mapped to its binary MIME type
    $mimes['w3mypq'] = 'application/octet-stream';
    return $mimes;
   }

    public function w3mypq_load_scripts() {

        if ( $this->should_load() ) {

            // Enqueue the Noble PQC Compiled library
            // Same need to be more below on wp_localize_script
            wp_enqueue_script(
                'noble-pq-final',
                //W3MYPQ_PLUGIN_URL . 'js/noble/noble-mlkem-mldsa-0.6.1.js',
                W3MYPQ_PLUGIN_URL . 'js/noble/noble-mlkem-mldsa-0.7.1.js',
                array(),
                //'0.6.1',
                '0.7.1',
                true
            );

            // Enqueue core front-end execution script
            wp_enqueue_script(
                'w3mypq-core',
                W3MYPQ_PLUGIN_URL . 'js/w3mypq.js',
                array('noble-pq-final'), // Force it to wait until noble-pq-final is compiled and verified
                '1.0.0',
                true
            );

            // Gather all the data we previously had in the header block
            $page_id = get_queried_object_id();
            $sender_pub_mldsa = '';

        if ( !empty( $this->w3mypq_opt['var_download_name']) && !empty( $this->w3mypq_opt['var_key_name']) )
        {
            if ( !empty($_GET[$this->w3mypq_opt['var_download_name']]) && !empty($_GET[$this->w3mypq_opt['var_key_name']]) ) {
                if ( isset($_GET['sid']) ) {
                    $sender_pub_mldsa = get_user_meta( intval($_GET['sid']), 'w3mypq_public_mldsa', true );
                    $sender_pub_mldsa = empty($sender_pub_mldsa) ? 0 : $sender_pub_mldsa;
                }
            }
         }

           // Calculate dynamic remaining daily bytes allocation
            $daily_quota_mb = isset( $this->w3mypq_opt['daily_quota'] ) ? absint( $this->w3mypq_opt['daily_quota'] ) : 100;
            $quota_bytes_limit = $daily_quota_mb * 1024 * 1024;

            $current_user = wp_get_current_user();
            $quota_tracking_key = 'w3mypq_quota_user_' . (int)$current_user->ID;
            $current_usage_bytes = absint( get_transient( $quota_tracking_key ) );

           // Remaining allocation bytes available (force minimum of 0 if exceeded)
            $remaining_quota_bytes = max( 0, $quota_bytes_limit - $current_usage_bytes );

            $max_upload  = wp_convert_hr_to_bytes( ini_get( 'upload_max_filesize' ) );
            $max_post    = wp_convert_hr_to_bytes( ini_get( 'post_max_size' ) );
            $limit       = min( $max_upload, $max_post );
            $limit_human = size_format($limit);

            $current_user     = wp_get_current_user();
            $public_key_mlkem = get_user_meta( $current_user->ID, 'w3mypq_public_mlkem', true );
            $public_key_mldsa = get_user_meta( $current_user->ID, 'w3mypq_public_mldsa', true );

            $custom_max_mb = isset( $this->w3mypq_opt['max_upload_size'] ) ? absint( $this->w3mypq_opt['max_upload_size'] ) : 0;
            $max_vault_file_bytes = ( $custom_max_mb > 0 ) ? ( $custom_max_mb * 1024 * 1024 ) : $limit;
            $max_allowed_recipients = isset( $this->w3mypq_opt['max_recipients'] ) ? absint( $this->w3mypq_opt['max_recipients'] ) : 10;

            $time_remaining_seconds = 0;
            if ( (int)$current_user->ID > 0 ) {
                $timeout_timestamp = get_option( '_transient_timeout_' . $quota_tracking_key );
                if ( $timeout_timestamp ) {
                    $time_remaining_seconds = max( 0, (int)$timeout_timestamp - time() );
                }
            }

           $var_download = isset($this->w3mypq_opt['var_download_name']) && !empty($this->w3mypq_opt['var_download_name'])
           ? $this->w3mypq_opt['var_download_name']
           : 'w3download';

           $var_key = isset($this->w3mypq_opt['var_key_name']) && !empty($this->w3mypq_opt['var_key_name'])
           ? $this->w3mypq_opt['var_key_name']
           : 'key';

            // Package and localize the config object onto the core script.
            wp_localize_script( 'w3mypq-core', 'w3mypqConfig', array(
                'root'                => esc_url_raw( rest_url('w3mypq/v1/') ),
                'nonce'               => wp_create_nonce( 'wp_rest' ),
                'current_user_id'     => (int)$current_user->ID,
                'current_user_login'  => $current_user->user_login,
                'current_user_email'  => $current_user->user_email,
                'public_key_mlkem'    => $public_key_mlkem,
                'public_key_mldsa'    => $public_key_mldsa,
              //'library_url'         => W3MYPQ_PLUGIN_URL . 'js/noble/noble-mlkem-mldsa-0.6.1.js',
                'library_url'         => W3MYPQ_PLUGIN_URL . 'js/noble/noble-mlkem-mldsa-0.7.1.js',
                'worker_url'          => W3MYPQ_PLUGIN_URL . 'js/worker.js',
                'zip_worker_url'      => W3MYPQ_PLUGIN_URL . 'js/w3zip-worker.js',
                'max_upload_size'     => (int)$limit,
                'max_upload_human'    => $limit_human,
                'sender_pub_mldsa'    => $sender_pub_mldsa,
                'w3mypqPermalink'     => esc_url_raw( get_permalink( $page_id ) ),
                'max_vault_file_size' => (int)$max_vault_file_bytes,
                'max_recipients'      => (int)$max_allowed_recipients,
                'remaining_quota'     => (int)$remaining_quota_bytes,
                'quota_reset_seconds' => (int)$time_remaining_seconds,
                'daily_quota_mb'      => (int)$daily_quota_mb,
                'var_download_name'   => esc_js($var_download),
                'var_key_name'        => esc_js($var_key)
            ));
        }
    }


function enqueue_w3mypq_footer_script() {

    if ( $this->should_load() ) {

     $custom_plugin_dir = WP_PLUGIN_DIR . '/w3mypq-custom/w3mypq-common-display.js';
     $default_file = W3MYPQ_PLUGIN_DIR . 'w3mypq-common-display.js';

    if ( file_exists( $custom_plugin_dir ) ) {

        $jsWCD = WP_PLUGIN_URL . '/w3mypq-custom/w3mypq-common-display.js';
    }

    if ( file_exists( $default_file ) ) {

        $jsWCD = W3MYPQ_PLUGIN_URL . 'w3mypq-common-display.js';
    }

    if( ! isset($jsWCD) ) return;

        wp_enqueue_script(
            'w3mypq-common-display',
            $jsWCD,
            array(),
            '3.0.0',
            true
        );
    }
}


function w3mypq_enqueue_style() {

  if ( $this->should_load() ) {
       # Use a custom css if it exist
       if (file_exists(ABSPATH.'wp-content/plugins/w3mypq-custom/w3mypq.css')){
        #include(ABSPATH.'wp-content/plugins/w3mypq-custom/w3mypq.css');
        $h = content_url( 'plugins/w3mypq-custom/w3mypq.css' );
       } else {
        # Use default
        $h = W3MYPQ_PLUGIN_URL . 'w3mypq.css';
        if ( ! file_exists( W3MYPQ_PLUGIN_DIR . 'w3mypq.css' ) ) {
          echo '<h2>File w3mypq.css not found into the w3mypq plugin folder.</h2>'; exit;
        }

       }

    wp_enqueue_style(
        'w3mypq-style',
        $h,
        array(),
        '1.0.0',
        'all' // Media type ('all', 'screen' or 'print')
    );
  }
}


  public function w3mypq_purge_old_files() {
    $upload_dir = wp_upload_dir();
    $path = $upload_dir['basedir'] . '/w3mypq_vault/';

    if ( is_dir($path) ) {

       // Isolate the retention hours setting (fall back to 48 hours if empty)
      $retention_hours = isset( $this->w3mypq_opt['file_retention'] ) ? absint( $this->w3mypq_opt['file_retention'] ) : 48;
      $expiration_threshold = $retention_hours * HOUR_IN_SECONDS;

        foreach ( glob("$path/*.txt") as $file ) {
            if ( time() - filemtime($file) > $expiration_threshold ) {
                wp_delete_file($file);
                $file_base_name = pathinfo( $file, PATHINFO_FILENAME );
                delete_transient( 'w3mypq_token_' . $file_base_name );
            }
        }
    }
  }

 /*
 * Shortcode to return the body content
 */

public function w3mypq_getBody_short() {

  if ( $this->should_load() ) {

   $custom_plugin_dir = WP_PLUGIN_DIR . '/w3mypq-custom/w3mypq_body.html';
   $default_file = W3MYPQ_PLUGIN_DIR . 'w3mypq_body.html';

   $allowed_roles = isset( $this->w3mypq_opt['allowed_roles'] ) && is_array( $this->w3mypq_opt['allowed_roles'] ) ? $this->w3mypq_opt['allowed_roles'] : array( 'administrator' );

        $current_user = wp_get_current_user();

        // Extract roles
        $user_roles = (array) $current_user->roles;

        // Check if the user has any matching role in the allowed list
        $has_access = false;
        foreach ( $user_roles as $role ) {
            if ( in_array( $role, $allowed_roles, true ) ) {
                $has_access = true;
                break;
            }
        }

        // If guests allowed, then all groups allowed
        if ( in_array( 'guest', $allowed_roles, true ) ) {
             $has_access = true;
        }

        // If user permissions not allowed
        if ( ! $has_access ) {
            return '<div class="w3mypq-notice"><p>' . esc_html__( 'You do not have permission to access the encryption vault.', 'w3mypq' ) . '</p></div>';
        }


    if ( file_exists( $custom_plugin_dir ) ) {
        ob_start();
        include $custom_plugin_dir;
        return ob_get_clean();
    }

    if ( file_exists( $default_file ) ) {
        ob_start();
        include $default_file;
        return ob_get_clean();
    }

    return '<h2>' . esc_html__( 'The file w3mypq_body.html was not found in the w3mypq plugin folder.', 'w3mypq' ) . '</h2>';
  }
}


    /**
     * Helper method to check if the shortcode is on the current page
     */
    private function should_load() {
        global $post;
        return ( is_a( $post, 'WP_Post' ) && has_shortcode( $post->post_content, 'w3mypq_short' ) );
    }


public function w3mypq_register_key_endpoint() {

register_rest_route( 'w3mypq/v1', '/u-save-public-keys', array(
    'methods'             => 'POST',
    'callback'            => array( $this, 'u_save_public_keys' ),
    'permission_callback' => function( $request ) {
        if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
            return new WP_Error( 'rest_forbidden', __( 'Security error: no permissions.', 'w3mypq' ), array( 'status' => 403 ) );
        }
        return true;
    },
));


register_rest_route( 'w3mypq/v1', '/store-file', array(
    'methods'             => 'POST',
    'callback'            => array( $this, 'handle_encrypted_upload' ),
    'args'                => array(
        'w3_mypqPermalink' => array(
            'type'              => 'string',
            'sanitize_callback' => 'esc_url_raw',
            'required'          => false,
        ),
    ),

    'permission_callback' => function( $request ) {
        if ( ! is_user_logged_in() ) {
            return new WP_Error( 'rest_forbidden', __( 'You must be logged in to upload files.', 'w3mypq' ), array( 'status' => 401 ) );
        }

         // --- Restrictive Gatekeeper Check ---

        $allowed_roles = isset( $this->w3mypq_opt['allowed_roles'] ) && is_array( $this->w3mypq_opt['allowed_roles'] ) ? $this->w3mypq_opt['allowed_roles'] : array( 'administrator' );
        $current_user  = wp_get_current_user();
        $user_roles    = (array) $current_user->roles;

        $is_allowed = false;
        foreach ( $user_roles as $role ) {
            if ( in_array( $role, $allowed_roles, true ) ) {
                $is_allowed = true;
                break;
            }
        }

        # Guests 0 -Never allowed
        $is_allowed = $current_user->ID < 1 ? false : $is_allowed;

        if ( ! $is_allowed ) {
            return new WP_Error( 'rest_forbidden', __( 'You are not allowed to upload files this way using w3mypq.', 'w3mypq' ), array( 'status' => 401 ) );
        }

        if ( current_user_can( 'upload_files' ) ) {
            return true;
        }

        if ( current_user_can( 'read' ) ) {
            return true;
        }

        return false;
    },
));

register_rest_route( 'w3mypq/v1', '/get-users', array(
    'methods'             => 'GET',
    'callback'            => array( $this, 'get_wp_users' ),
    'permission_callback' => function( $request ) {
        if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
            return new WP_Error( 'rest_forbidden', __( 'Security error: no permissions.', 'w3mypq' ), array( 'status' => 403 ) );
        }
        return true;
    },
));

register_rest_route( 'w3mypq/v1', '/get-bulk-keys', array(
    'methods'             => 'POST',
    'callback'            => array( $this, 'get_bulk_public_keys' ),
    'permission_callback' => function( $request ) {
        if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
            return new WP_Error( 'rest_forbidden', __( 'Security error: no permissions.', 'w3mypq' ), array( 'status' => 403 ) );
        }
        return true;
    },
));

register_rest_route( 'w3mypq/v1', '/send-emails', array(
    'methods'             => 'POST',
    'callback'            => array( $this, 'send_emails' ),
    'permission_callback' => function( $request ) {
        if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
            return new WP_Error( 'rest_forbidden', __( 'Security error: no permissions.', 'w3mypq' ), array( 'status' => 403 ) );
        }
        return true;
    },
));


register_rest_route( 'w3mypq/v1', '/get-encrypted-content', array(
    // NOTE: '__return_true' is used intentionally because this public endpoint
    // relies on unique, cryptographic token validation instead of WordPress login states.
        'methods'             => 'GET',
        'callback'            => array( $this, 'get_encrypted_content' ),
        'permission_callback' => '__return_true',
 ));

  // Endpoint for BPQ - Lookup to get the sender's public ML-DSA key
register_rest_route('w3mypq/v1', '/get-sender-key', array(
    'methods'             => 'POST',
    'callback'            => array($this, 'w3mypq_rest_get_sender_key'),
    'permission_callback' => '__return_true',
    // WordPress reads this array and handles the security/checks automatically
    'args'                => array(
        'sender' => array(
            'required'          => true,
            'sanitize_callback' => 'sanitize_text_field',
        ),
    ),
));


  // Endpoint for BPQ (BennyPQ) START

  // NOTE: '__return_true' is used intentionally
  // Cryptographic (ML-DSA sign) challenge validation instead of WordPress login states.
register_rest_route('w3mypq/v1', '/share-payload', array(
    'methods'             => 'POST',
    'callback'            => array($this, 'w3mypq_handle_incoming_rest_payload'),
    'permission_callback' => '__return_true',
    'args'                => array(
        'chunk_index' => array(
            'required'          => true,
            // Wrap intval inside a function to handle WordPress arguments cleanly
            'sanitize_callback' => function($value) {
                return intval($value);
            },
        ),
        'metadata' => array(
            'required'          => true,
            'sanitize_callback' => 'sanitize_textarea_field',
            'validate_callback' => function($param) {
                $decoded = json_decode($param, true);
                return is_array($decoded);
            }
        ),
    ),
));

}

public function w3mypq_rest_get_sender_key(WP_REST_Request $request) {
    $sender_identifier = sanitize_text_field($request->get_param('sender'));

    if (empty($sender_identifier)) {
        return new WP_Error('missing_sender', 'Sender name is required.', array('status' => 400));
    }

    // Resolve user by login or email address
    $sender_user = (is_email($sender_identifier) !== false) ? get_user_by('email', sanitize_email($sender_identifier)) : get_user_by('login', sanitize_user($sender_identifier));

    if (!$sender_user) {
        return new WP_Error('invalid_user', 'User not found on this host.', array('status' => 404));
    }

    // Retrieve the user's public post-quantum ML-DSA 87 key
    $public_mldsa = get_user_meta($sender_user->ID, 'w3mypq_public_mldsa', true);

    if (empty($public_mldsa)) {
        return new WP_Error('no_key', 'The user does not have an ML-DSA public key loaded on their profile. Aborted.', array('status' => 404));
    }

    // Generate an unpredictable transient cryptographic challenge token
    $random_challenge_text = wp_generate_password(16, false);

    // Bind this challenge token in the database for 5 minutes max
    $transient_key = 'w3_bpq_chal_' . md5($sender_user->user_login);
    set_transient($transient_key, $random_challenge_text, 5 * MINUTE_IN_SECONDS);

    return new WP_REST_Response(array(
        'status'     => 'success',
        'public_key' => $public_mldsa,
        'challenge'  => $random_challenge_text
    ), 200);
}


public function w3mypq_handle_incoming_rest_payload(WP_REST_Request $request) {
    $file_params = $request->get_file_params();
    $metadata_json = $request->get_param('metadata');
    $chunk_index = intval($request->get_param('chunk_index'));


    // If the administrative storage endpoint is left blank, kill the transmission process instantly
    // The endpoint is closed and the feature NOT active
    if (empty($this->w3mypq_opt['vault_url'])) {
        return new WP_Error('configuration_error', 'Upload process terminated: The system administrator has not configured a valid vault URL routing base.', array('status' => 500));
    }

    if (empty($file_params['ciphered_payload']) || empty($metadata_json)) {
        return new WP_Error('missing_data', 'Missing multi-part data.', array('status' => 400));
    }

    $metadata = json_decode($metadata_json, true);
    if (!is_array($metadata)) {
        return new WP_Error('invalid_metadata', 'Malformed metadata payload.', array('status' => 400));
    }

    $upload_id = empty($metadata['upload_id']) ? false : sanitize_key($metadata['upload_id']);
    $total_chunks = empty($metadata['total_chunks']) ? false : intval($metadata['total_chunks']);
    // If it is an old BPQ version, maybe the var 'total_bytes' is not set
    $total_bytes = isset($metadata['total_bytes']) ? intval($metadata['total_bytes']) : 0;
    $sender_login = empty($metadata['sender']) ? false : sanitize_text_field($metadata['sender']);

    if( !$upload_id OR !$total_chunks OR !$sender_login OR $total_bytes < 1 ){
        return new WP_REST_Response(array(
        'status'  => 'error',
        'message' => 'Security Abort: Missing Data.'
        ), 401);
    }

    $user = (is_email($sender_login))
        ? get_user_by('email', sanitize_email($sender_login))
        : get_user_by('login', sanitize_user($sender_login));

    if ($user) {
        $user_roles = (array) $user->roles;
    } else {
        return new WP_REST_Response(array(
            'status'  => 'error',
            'message' => 'Security Abort: No corresponding user found.'
        ), 401);
    }

    $allowed_roles = isset($this->w3mypq_opt['allowed_roles']) && is_array($this->w3mypq_opt['allowed_roles'])
        ? $this->w3mypq_opt['allowed_roles']
        : array('administrator');

    $is_allowed = false;
    foreach ($user_roles as $role) {
        if (in_array($role, $allowed_roles, true)) {
            $is_allowed = true;
            break;
        }
    }

    if (!$is_allowed) {
        return new WP_REST_Response(array(
            'status'  => 'error',
            'message' => 'Security Abort: You are not authorized to upload.'
        ), 401);
    }

      require_once ABSPATH . 'wp-admin/includes/file.php';

      if ( ! WP_Filesystem() ) {
       return new WP_Error( 'fs_error', __( 'Filesystem error initializing subsystems.', 'w3mypq' ), array( 'status' => 500 ) );
      }

       global $wp_filesystem;

    // --- DAILY UPLOAD QUOTA RESTRICTION CHECK ---
    $daily_quota = isset($this->w3mypq_opt['daily_quota'])
        ? absint($this->w3mypq_opt['daily_quota']) * 1024 * 1024
        : 0;

    if ($daily_quota > 0) {
        $incoming_size = intval($file_params['ciphered_payload']['size']);
        $transient_key = 'w3mypq_quota_user_' . $user->ID;
        $current_quota = intval(get_transient($transient_key));

        // Check also that the payload does not exceed the $daily_quota from the start so as not to exhaust the user's daily quota.
        // total_bytes sent by BPQ since 3.2.6
        if ( ($current_quota + $total_bytes) > $daily_quota OR ($current_quota + $incoming_size) > $daily_quota ) {

         $upload_dir = wp_upload_dir();
         $user_salt = md5($sender_login);
         $temp_assembly_dir = $upload_dir['basedir'] . '/w3mypq_staging/bpq_' . $user_salt . '_' . sanitize_file_name($upload_id) . '/';

          $wp_filesystem->delete( $temp_assembly_dir, true );

          if ( ($current_quota + $total_bytes) > $daily_quota ){
           $msg = 'Security Abort: The payload exceeds your daily upload quota.';
          } else {
           $msg = 'Security Abort: You have exceeded your daily upload quota.';
          }

            return new WP_REST_Response(array(
                'status'  => 'error',
                'message' => $msg
            ), 403);
        }
        set_transient($transient_key, $current_quota + $incoming_size, DAY_IN_SECONDS);
    }

    // Dynamic Transient Session Key Structure for Security Validation
    $w3_session_key = 'w3_bpq_session_' . md5($user->ID . '_' . $upload_id);

    // Enforce active session validation for chunks higher than zero
    if ($chunk_index > 0) {
        $provided_token = isset($metadata['w3_session_token']) ? sanitize_text_field($metadata['w3_session_token']) : '';
        $stored_token = get_transient($w3_session_key);

        if ( empty($stored_token) || empty($provided_token) || $stored_token !== $provided_token ) {
            return new WP_REST_Response(array(
                'status'  => 'error',
                'message' => 'Security Abort: Invalid or expired upload tracking session.'
            ), 403);
        }
    }

    // --- ZERO-KNOWLEDGE ML-DSA HANDSHAKE VERIFICATION ---
    if (0 === $chunk_index) {
        $handshake_text = sanitize_text_field($metadata['handshake_text']);
        $handshake_sign = sanitize_text_field($metadata['handshake_sign']);

        if (empty($handshake_text) || empty($handshake_sign)) {
            return new WP_REST_Response(array(
                'status'  => 'error',
                'message' => 'Security Abort: Missing handshake parameters.'
            ), 401);
        }

        $transient_chal_key = 'w3_bpq_chal_' . md5($sender_login);
        $stored_challenge_text = get_transient($transient_chal_key);

        if (!$stored_challenge_text || $stored_challenge_text !== $handshake_text) {
            return new WP_REST_Response(array(
                'status'  => 'error',
                'message' => 'Security Abort: Handshake token mismatch.'
            ), 403);
        }

        $sender_mldsa_pubkey = get_user_meta($user->ID, 'w3mypq_public_mldsa', true);
        if (empty($sender_mldsa_pubkey)) {
            return new WP_REST_Response(array(
                'status'  => 'error',
                'message' => 'Missing public ML-DSA key on the user\'s profile.'
            ), 403);
        }

        try {
            $cleaned_pubkey_hex = strtolower(preg_replace('/[^a-f0-9]/i', '', $sender_mldsa_pubkey));
            $cleaned_signature_hex = strtolower(preg_replace('/[^a-f0-9]/i', '', $handshake_sign));
            $msg_bytes = "w3mypq-file-sig-v1:" . $handshake_text;
            $sig_bytes = hex2bin($cleaned_signature_hex);
            $pub_bytes = hex2bin($cleaned_pubkey_hex);

            $is_handshake_authentic = \ParagonIE\PQCrypto\Compat::mldsa87_verify($pub_bytes, $sig_bytes, $msg_bytes);

            if (!$is_handshake_authentic) {
                return new WP_REST_Response(array(
                    'status'  => 'error',
                    'message' => 'Cryptographic Abort: ML-DSA signature check failed.'
                ), 401);
            }

            delete_transient($transient_chal_key);

            // Establish and store a secure upload tracking token upon successful verification
            $w3_session_token = wp_generate_password(32, false);
            set_transient($w3_session_key, $w3_session_token, 1 * HOUR_IN_SECONDS);

        } catch (\Throwable $cryptoException) {
            return new WP_REST_Response(array(
                'status'  => 'error',
                'message' => 'Crypto polyfill error: ' . $cryptoException->getMessage()
            ), 500);
        }
    }

    $upload_dir = wp_upload_dir();
    $user_salt = md5($sender_login);
    $temp_assembly_dir = $upload_dir['basedir'] . '/w3mypq_staging/bpq_' . $user_salt . '_' . sanitize_file_name($upload_id) . '/';

    if (!file_exists($temp_assembly_dir)) {
        wp_mkdir_p($temp_assembly_dir);
        $htaccess_path = $temp_assembly_dir . '/.htaccess';
        if (!file_exists($htaccess_path)) {
            @file_put_contents($htaccess_path, "Deny from all");
        }
    }

    $uploaded_chunk = $file_params['ciphered_payload'];
    $chunk_target_destination = $temp_assembly_dir . 'part_' . $chunk_index . '.tmp';

    if (!move_uploaded_file($uploaded_chunk['tmp_name'], $chunk_target_destination)) {

        $wp_filesystem->delete( $temp_assembly_dir, true );
        delete_transient($w3_session_key);
         return new WP_Error('write_failure', 'Chunk tracking storage drop.', array('status' => 500));
    }
    if ($chunk_index === ($total_chunks - 1)) {
        $vault_path = $upload_dir['basedir'] . '/w3mypq_vault';
        if (!file_exists($vault_path)) {
            wp_mkdir_p($vault_path);
            $htaccess_vault = $vault_path . '/.htaccess';
            if (!file_exists($htaccess_vault)) {
                @file_put_contents($htaccess_vault, "Deny from all");
            }
        }

        $token = wp_generate_password(32, false);
        $final_scrambled_filename = 'msg_' . time() . '_' . wp_generate_password(8, false) . '.txt';
        $final_output_path = $vault_path . '/' . $final_scrambled_filename;
        $master_output_stream = fopen($final_output_path, 'wb');

        if (!$master_output_stream) {
            return new WP_Error('assembly_failed', 'Could not open final container file.', array('status' => 500));
        }

        for ($i = 0; $i < $total_chunks; $i++) {
            $current_part_path = $temp_assembly_dir . 'part_' . $i . '.tmp';
            if (file_exists($current_part_path)) {
                $part_stream = fopen($current_part_path, 'rb');
                if ($part_stream) {
                    while (!feof($part_stream)) {
                        fwrite($master_output_stream, fread($part_stream, 8192));
                    }
                    fclose($part_stream);
                    unlink($current_part_path);
                }
            }
        }
        fclose($master_output_stream);
        $wp_filesystem->delete( $temp_assembly_dir, true );

        // Terminate the transient session to protect against future replay attempts
        delete_transient($w3_session_key);

        $resolved_recipient_ids = array();
        $unresolved_warnings = array();
        foreach ($metadata['recipients'] as $recipient) {
            $recipient = sanitize_text_field(trim($recipient));
            $user_rec = get_user_by('login', sanitize_user($recipient));
            if (!$user_rec && is_email($recipient) !== false) {
                $user_rec = get_user_by('email', sanitize_email($recipient));
            }
            if (!$user_rec) {
                $user_rec = get_user_by('slug', sanitize_user($recipient));
            }

            if ($user_rec) {
                $resolved_recipient_ids[] = $user_rec->ID;
            } else {
                $unresolved_warnings[] = $recipient;
            }
        }

        if (empty($resolved_recipient_ids)) {
            @unlink($final_output_path);
            return new WP_Error('no_recipients', 'Unable to resolve any recipients.', array('status' => 404));
        }

        $file_base_name = pathinfo($final_scrambled_filename, PATHINFO_FILENAME);
        $retention_hours = isset($this->w3mypq_opt['file_retention']) ? absint($this->w3mypq_opt['file_retention']) : 48;
        set_transient('w3mypq_token_' . $file_base_name, $token, $retention_hours * HOUR_IN_SECONDS);

        $permalink = isset($metadata['w3_mypqPermalink']) ? esc_url_raw($metadata['w3_mypqPermalink']) : home_url();

        if (!empty($this->w3mypq_opt["vault_url"])) {
            $downloadLink = $this->w3mypq_opt["vault_url"];
            $sanitized_url = esc_url_raw($this->w3mypq_opt["vault_url"]);
            $downloadLink = wp_specialchars_decode($sanitized_url);

            if (strpos($downloadLink, '?') !== false) {
                $raw_link = $downloadLink . "&".$this->w3mypq_opt['var_download_name']."=$final_scrambled_filename&".$this->w3mypq_opt['var_key_name']."=$token&sid=" . $user->ID;
            } else {
                if (substr($downloadLink, -1) !== '/') {
                    $downloadLink = $downloadLink . '/';
                }
                $raw_link = $downloadLink . "?".$this->w3mypq_opt['var_download_name']."=$final_scrambled_filename&".$this->w3mypq_opt['var_key_name']."=$token&sid=" . $user->ID;
            }
            $download_link = wp_nonce_url($raw_link, 'w3_download_action');
        } else {
            $raw_link = $permalink . "?w3download=$final_scrambled_filename&".$this->w3mypq_opt['var_key_name']."=$token&sid=" . $user->ID;
            $download_link = wp_nonce_url($raw_link, 'w3_download_action');
        }

        $email_request = new WP_REST_Request('POST', '/wp-json/w3mypq/v1/send-emails');
        $email_request->set_param('unames', $resolved_recipient_ids);
        $email_request->set_param('downloadLink', esc_url_raw($download_link));
        $email_request->set_param('senderFromBPQ', sanitize_user($user->user_login));
        $this->send_emails($email_request);

        return new WP_REST_Response(array(
            'status'    => 'success',
            'message'   => 'Package validated and shared.',
            'shared_to' => $resolved_recipient_ids,
            'warnings'  => $unresolved_warnings
        ), 200);
    }

    $current_tracking_token = get_transient($w3_session_key);
    return new WP_REST_Response(array(
        'status'           => 'chunk_saved',
        'message'          => "Segment block index position {$chunk_index} captured safely.",
        'w3_session_token' => $current_tracking_token
    ), 200);
}


// ------------ END ABOUT BPQ GATEWAY

public function get_encrypted_content( $request ) {
    $filename = sanitize_file_name( $request['file'] );
    $token    = sanitize_text_field( $request['key'] );

    $file_base_name = pathinfo( $filename, PATHINFO_FILENAME );

    // Reads from temporary transient cache instead of option table
    $saved_token = get_transient( 'w3mypq_token_' . $file_base_name );

 if ( $saved_token && $saved_token === $token ) {
        $upload_dir = wp_upload_dir();
        $file_path  = $upload_dir['basedir'] . '/w3mypq_vault/' . $filename;

        // Only require the main filesystem entry file
        require_once ABSPATH . 'wp-admin/includes/file.php';

  if ( WP_Filesystem() ) {
     global $wp_filesystem;

   if ( $wp_filesystem->exists( $file_path ) ) {

    header( 'Content-Type: application/octet-stream' );
    header( 'Content-Disposition: inline; filename="' . esc_attr( $filename ) . '"' );
    header( 'Content-Length: ' . $wp_filesystem->size( $file_path ) );

    // Clear system output buffers to prevent corruption strings from prepending
    if ( ob_get_level() ) {
        ob_end_clean();
    }
    flush();

    // Stream the binary data cleanly to the user.
    $file_handle = fopen( $file_path, 'rb' );
    if ( $file_handle ) {
        fpassthru( $file_handle );
        fclose( $file_handle );
    }
    exit;
   }
  }
 }

    // If the file/token is wrong return a standard error
    return new WP_Error( 'fail', __( 'Invalid link.', 'w3mypq' ), array( 'status' => 404 ) );

}


public function send_emails( $request ) {

    // Grab parameters safely from the request object
    # NOTE: unames are IDS! to be changed all over the frontend code!
    $uids          = $request->get_param( 'unames' );
    $raw_download  = $request->get_param( 'downloadLink' );

    if(!empty($request->get_param( 'senderFromBPQ' ))){
     $sender_name = sanitize_user($request->get_param( 'senderFromBPQ' ));
     $current_user  = wp_get_current_user();
    } else {
       $current_user  = wp_get_current_user();
       $sender_name   = $current_user->display_name;
     }

    /*$current_user  = wp_get_current_user();
    $sender_name   = $current_user->display_name;*/

    if ( empty( $uids ) ) {
     return new WP_Error( 'no_users', __( 'No users were provided, and no emails were sent.', 'w3mypq' ), array( 'status' => 404 ) );
    }

    // Sanitize the string parameter as a raw server-executable URL path
    $sanitized_url = esc_url_raw( $raw_download );
    // Convert HTML entities like &amp; back into raw literal symbols (&) for plain text email transport
    $downloadLink  = wp_specialchars_decode( $sanitized_url );

    // Plain Text Message context
    $subject = sprintf( __( 'New Encrypted Message from %s', 'w3mypq' ), $sender_name );
    $message = sprintf(
        __( "Hello,\n\n%1\$s has sent you an encrypted file.\n\nYou can download it here:\n%2\$s\n\nNote: Decrypting this file requires your associated Private ML-KEM key.", 'w3mypq' ),
        $sender_name,
        $downloadLink
    );

    // Turn parameters array into a clean matrix of safe integer IDs
    # TODO: This var name need to be fixed/changed all over: note that unames are int ids!
    $ids = is_array( $uids ) ? array_map( 'absint', $uids ) : array( absint( $uids ) );
    $someoneFailed = false;

    foreach ( $ids as $user_id ) {
        if ( empty( $user_id ) ) {
            continue;
        }

        $user = get_user_by( 'ID', $user_id );

        if ( $user && is_email( $user->user_email ) ) {
            wp_mail( $user->user_email, $subject, $message );
        } else {
            $someoneFailed = true;
        }
    }

    if ( $someoneFailed ) {
        return rest_ensure_response( array(
            'success' => false,
            'message' => 'Some or all email(s) may not have been sent.'
        ) );
    }

    return rest_ensure_response( array(
        'success' => true,
        'message' => 'Email(s) sent!'
    ) );
}


public function u_save_public_keys( $request ) {

    // Context-specific parameter sanitization for multi-line block payloads
    $mlkem_public_key = sanitize_textarea_field( $request->get_param( 'mlkem_public_key' ) );
    $mldsa_public_key = sanitize_textarea_field( $request->get_param( 'mldsa_public_key' ) );

    $user_id = absint( get_current_user_id() );

    if ( ! empty( $mlkem_public_key ) && $user_id > 0 ) {
        // Store public keys inside database metadata space cleanly
        update_user_meta( $user_id, 'w3mypq_public_mlkem', $mlkem_public_key );
        update_user_meta( $user_id, 'w3mypq_public_mldsa', $mldsa_public_key );

        return new WP_REST_Response( array(
            'success' => true,
            'message' => esc_html__( 'ML-KEM (Encryption) and ML-DSA (Identity) Public keys saved!', 'w3mypq' )
        ), 200 );
    }

    return new WP_Error( 'no_key', __( 'No keys provided', 'w3mypq' ), array( 'status' => 400 ) );
}


public function w3mypq_display_profile_key_field( $user ) {

    wp_nonce_field( 'w3mypq_save_profile', 'w3mypq_nonce' );
    ?>
    <br><br>
    <h3><?php esc_html_e("w3mypq Settings", "w3mypq"); ?></h3>
    <table class="form-table">
        <tr>
            <th><label for="w3mypq_public_mlkem">
                <?php esc_html_e("Public ML-KEM", "w3mypq"); ?>
                <br>
                <?php esc_html_e("(Encryption) Key", "w3mypq"); ?>
                </label></th>
            <td>
                <textarea name="w3mypq_public_mlkem" id="w3mypq_public_mlkem" rows="5" cols="30" class="regular-text" style="font-family:monospace;"><?php echo esc_textarea( get_user_meta( $user->ID, 'w3mypq_public_mlkem', true ) ); ?></textarea>
                <br />
                <span class="description">
                    <?php esc_html_e("This is your ML-KEM public key, used for secure communication (to encrypt data).", "w3mypq"); ?>
                    <br>
                    <?php esc_html_e("You may replace it with your own ML-KEM-1024 public key generated with BPQ.", "w3mypq"); ?>
                </span>
            </td>
        </tr>

         <tr>
            <th><label for="w3mypq_public_mldsa">
                <?php esc_html_e("Public ML-DSA", "w3mypq"); ?>
                <br>
                <?php esc_html_e("(Sign check) Key", "w3mypq"); ?>
                </label></th>
            <td>
                <textarea name="w3mypq_public_mldsa" id="w3mypq_public_mldsa" rows="5" cols="30" class="regular-text" style="font-family:monospace;"><?php echo esc_textarea( get_user_meta( $user->ID, 'w3mypq_public_mldsa', true ) ); ?></textarea>
                <br />
                <span class="description">
                  <?php esc_html_e("This is your ML-DSA public key, used by recipients to verify the digital signature and ensure the authenticity and integrity of the file.", "w3mypq"); ?>
                    <br>
                    <?php esc_html_e("You may replace it with your own ML-DSA-87 public key generated with BPQ.", "w3mypq"); ?>
                </span>
            </td>
        </tr>
    </table>
    <?php
}


public function w3mypq_validate_and_save_profile_keys( &$errors, $update, &$user ) {

    $nonce = isset( $_POST['w3mypq_nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['w3mypq_nonce'] ) ) : '';
    if ( ! wp_verify_nonce( $nonce, 'w3mypq_save_profile' ) ) {
        return;
    }

    // Check if current operator has permission to edit this profile
    if ( ! current_user_can( 'edit_user', $user->ID ) ) {
        return;
    }

    // Verify the ML-KEM Public key
    if ( isset( $_POST['w3mypq_public_mlkem'] ) && ! empty( trim( $_POST['w3mypq_public_mlkem'] ) ) ) {
        // Pass the explicit 'mlkem' string parameter flag to reject long 5184 signatures
        $validated_mlkem = $this->w3mypq_sanitize_and_verify_pq_key( wp_unslash( $_POST['w3mypq_public_mlkem'] ), 'mlkem' );

        if ( false !== $validated_mlkem ) {
            // Success: Commit pristine hex key directly to database user metadata options
            update_user_meta( $user->ID, 'w3mypq_public_mlkem', $validated_mlkem );
        } else {
            // FAILURE: Append an error into the native WP core error payload array matrix
            $errors->add(
                'w3mypq_mlkem_error',
                __( '<b>w3myPQ Security Error:</b> The pasted ML-KEM Public Key has an invalid length or contains forbidden characters. Verified keys must be 1024-bit NIST compliant (3,136 hex chars).', 'w3mypq' )
            );
        }
    } else if ( isset( $_POST['w3mypq_public_mlkem'] ) ) {
        // If the user deliberately emptied the field, delete the key cleanly
        delete_user_meta( $user->ID, 'w3mypq_public_mlkem' );
    }

    // Verify the ML-DSA Public key
    if ( isset( $_POST['w3mypq_public_mldsa'] ) && ! empty( trim( $_POST['w3mypq_public_mldsa'] ) ) ) {
        // Pass the explicit 'mldsa' string parameter flag to reject short 3136 keys
        $validated_mldsa = $this->w3mypq_sanitize_and_verify_pq_key( wp_unslash( $_POST['w3mypq_public_mldsa'] ), 'mldsa' );

        if ( false !== $validated_mldsa ) {
            update_user_meta( $user->ID, 'w3mypq_public_mldsa', $validated_mldsa );
        } else {
            // Append an error into the native WP core error
            $errors->add(
                'w3mypq_mldsa_error',
                __( '<b>w3myPQ Security Error:</b> The pasted ML-DSA Public Key has an invalid length or contains forbidden characters. Verified signatures must be DSA-87 compliant (5,184 hex chars).', 'w3mypq' )
            );
        }
    } else if ( isset( $_POST['w3mypq_public_mldsa'] ) ) {
        delete_user_meta( $user->ID, 'w3mypq_public_mldsa' );
    }
}



public function w3mypq_save_profile_key_field( $user_id ) {

    $nonce = isset( $_POST['w3mypq_nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['w3mypq_nonce'] ) ) : '';

    if ( ! wp_verify_nonce( $nonce, 'w3mypq_save_profile' ) ) {
        return;
    }

    // Only allow users who can edit this user to save the key
    if ( ! current_user_can( 'edit_user', $user_id ) ) {
        return new WP_Error( 'no_permission', __( 'You cannot save the Public key for this user.', 'w3mypq' ), array( 'status' => 400 ) );
    }

    // EXTRACTION & DIMENSION CHECK FOR ML-KEM 1024 PUBLIC KEY
    if ( isset( $_POST['w3mypq_public_mlkem'] ) ) {
        // Run the input string through your secure regex boundary filter method
        $validated_mlkem = $this->w3mypq_sanitize_and_verify_pq_key( wp_unslash( $_POST['w3mypq_public_mlkem'] ) );

        if ( false !== $validated_mlkem ) {
            // Save ONLY the verified, clean, unpadded alphanumeric hex string block
            update_user_meta( $user_id, 'w3mypq_public_mlkem', $validated_mlkem );
            delete_user_meta( $user_id, 'w3mypq_mlkem_key_error' ); // Remove old error notices if clear
        } else {
            // Flag an error row option so your admin profile screen can show a warning notification
            update_user_meta( $user_id, 'w3mypq_mlkem_key_error', 'invalid_key_dimension' );
        }
    }

    // EXTRACTION & DIMENSION CHECK FOR ML-DSA PUBLIC KEY
    if ( isset( $_POST['w3mypq_public_mldsa'] ) ) {
        $validated_mldsa = $this->w3mypq_sanitize_and_verify_pq_key( wp_unslash( $_POST['w3mypq_public_mldsa'] ) );

        if ( false !== $validated_mldsa ) {
            update_user_meta( $user_id, 'w3mypq_public_mldsa', $validated_mldsa );
            delete_user_meta( $user_id, 'w3mypq_mldsa_key_error' );
        } else {
            update_user_meta( $user_id, 'w3mypq_mldsa_key_error', 'invalid_key_dimension' );
        }
    }
}


public function handle_encrypted_upload( $request ) {
    $params = $request->get_body_params();
    $files  = $request->get_file_params();


    if ( empty( $files['w3_encrypted_payload'] ) ) {
        return new WP_Error( 'no_file', __( 'No file uploaded.', 'w3mypq' ), array( 'status' => 400 ) );
    }

    $raw_file  = $files['w3_encrypted_payload'];
    $permalink = isset( $params['w3_mypqPermalink'] ) ? esc_url_raw( $params['w3_mypqPermalink'] ) : home_url();
    $uid       = absint( get_current_user_id() );
    // Set to 0 by default, so if it not exist it will exhaust the user's daily quota, behaving exactly as it did before.
    $totPayload_size = !empty( $params['totPayload_size'] ) ? intval( $params['totPayload_size'] ) : 0;

    // Extract Chunk Metadata Parameters Safely
    $file_uuid    = isset( $params['file_uuid'] ) ? sanitize_key( $params['file_uuid'] ) : '';
    $chunk_index  = isset( $params['chunk_index'] ) ? absint( $params['chunk_index'] ) : 0;
    $total_chunks = isset( $params['total_chunks'] ) ? absint( $params['total_chunks'] ) : 1;

    if ( empty( $file_uuid ) ) {
        return new WP_Error( 'missing_uuid', __( 'Missing chunk tracking identifier payload.', 'w3mypq' ), array( 'status' => 400 ) );
    }

    // Strict Extension Inspection Validation Block
    $file_ext = strtolower( pathinfo( $raw_file['name'], PATHINFO_EXTENSION ) );
    if ( $file_ext !== 'w3mypq' ) {
        return new WP_Error( 'invalid_type', __( 'Security error: Only .w3mypq files are permitted.', 'w3mypq' ), array( 'status' => 403 ) );
    }

    // --- START OF DAILY USER STORAGE QUOTA SECURITY CHECK BLOCK ---
    // Only enforce rolling limits for authenticated profiles (Guests cannot write to disk)
    if ( $uid > 0 ) {
        $daily_quota_setting_mb = isset( $this->w3mypq_opt['daily_quota'] ) ? absint( $this->w3mypq_opt['daily_quota'] ) : 20;

            $quota_max_allowed_bytes = $daily_quota_setting_mb * 1024 * 1024;

            $quota_tracking_transient_key = 'w3mypq_quota_user_' . $uid;
            $current_usage_bytes_logged   = absint( get_transient( $quota_tracking_transient_key ) );

            // Get the size of the CURRENT chunk being uploaded right now
            $current_chunk_size = isset( $raw_file['size'] ) ? absint( $raw_file['size'] ) : 0;

            // Get the total expected file size for the guard check
            $total_file_size = isset( $params['total_file_size'] ) ? absint( $params['total_file_size'] ) : $current_chunk_size;

            // CRITICAL FIX: Guard evaluation logic
            // On Chunk 0, we check if the entire file fits in the remaining quota.
            // On subsequent chunks, we only check if the current usage has somehow blown past the max.
            if ( 0 === $chunk_index ) {
                $is_quota_exceeded = ( $current_usage_bytes_logged + $total_file_size ) > $quota_max_allowed_bytes;
            } else {
                $is_quota_exceeded = ( $current_usage_bytes_logged + $current_chunk_size ) > $quota_max_allowed_bytes;
            }

            // Check that the full payload does not exceed the remaining quota so as to prevent exhausting it with a failed upload.

            $current_usage_bytes_logged = round($current_usage_bytes_logged / 1048576, 2);
            $totPayload_size = round($totPayload_size / 1048576, 2);

            $remaining_quota = $daily_quota_setting_mb - $current_usage_bytes_logged;

            if ( $totPayload_size > $remaining_quota )
            {
             return new WP_Error(
              'file_too_big',
                sprintf(
                   __( 'Security error: The file dimension exceeded your daily storage allocation limit. Remaining upload bandwidth for today: %s.', 'w3mypq' ),
                        size_format( max( 0, $quota_max_allowed_bytes - $current_usage_bytes_logged ) )
                ),
                    array( 'status' => 403 )
             );
            }

            if ( $current_usage_bytes_logged >= $quota_max_allowed_bytes || $is_quota_exceeded ) {
                return new WP_Error(
                    'quota_exhausted',
                    sprintf(
                        __( 'Security error: You have exceeded your daily storage allocation limit. Remaining upload bandwidth for today: %s.', 'w3mypq' ),
                        size_format( max( 0, $quota_max_allowed_bytes - $current_usage_bytes_logged ) )
                    ),
                    array( 'status' => 403 )
                );
            }

            // Calculate remaining TTL for the rolling daily limit
            $timeout_timestamp = get_option( '_transient_timeout_' . $quota_tracking_transient_key );
            $current_time = time();
            $remaining_ttl = ( $timeout_timestamp && $timeout_timestamp > $current_time ) ? ( $timeout_timestamp - $current_time ) : DAY_IN_SECONDS;
        #
        # remaining_quota (remaining_ttl) need to reset on frontend when time elapsed
        #if (timeSpan) timeSpan.innerHTML = "<br>(Quota clear)";
        # $remaining_ttl =  70;

            // Increment the transient strictly by the actual processed bytes
            // This prevents the duplicate total_file_size compound math error on chunk loops.
            set_transient(
                $quota_tracking_transient_key,
                $current_usage_bytes_logged + $current_chunk_size,
                $remaining_ttl
            );
    }
    // --- END OF DAILY USER QUOTA CHECK BLOCK ---


    // --- DYNAMIC MAXIMUM FILE SIZE CEILING SECURITY CHECK ---

    $custom_max_mb = isset( $this->w3mypq_opt['max_upload_size'] ) ? absint( $this->w3mypq_opt['max_upload_size'] ) : 2;

    if ( $custom_max_mb > 0 ) {
        $max_allowed_bytes = $custom_max_mb * 1024 * 1024;
        // Verify the entire batch allocation size parameter passed
        $total_file_size = isset( $params['total_file_size'] ) ? absint( $params['total_file_size'] ) : $raw_file['size'];

        if ( $total_file_size > $max_allowed_bytes ) {
            return new WP_Error( 'file_too_large', sprintf( __( 'Security error: File size exceeds the limit of %d MB allowed by the administrator.', 'w3mypq' ), $custom_max_mb ), array( 'status' => 403 ) );
        }
    }
    // --- END OF SIZE CHECK SECURITY BLOCK ---

    // Initialize Core Filesystem Interceptor Layer
    require_once ABSPATH . 'wp-admin/includes/file.php';
    if ( ! WP_Filesystem() ) {
      return new WP_Error( 'fs_error', __( 'Filesystem error initializing subsystems.', 'w3mypq' ), array( 'status' => 500 ) );
    }
    global $wp_filesystem;

    $upload_dir   = wp_upload_dir();
    $staging_path = $upload_dir['basedir'] . '/w3mypq_staging';
    $vault_path   = $upload_dir['basedir'] . '/w3mypq_vault';

    // Establish Protected Storage Folders
    if ( ! file_exists( $staging_path ) ) {
        wp_mkdir_p( $staging_path );
        $wp_filesystem->put_contents( $staging_path . '/.htaccess', "Deny from all" );
    }

    $staging_file = $staging_path . '/' . sanitize_file_name( $file_uuid ) . '.part';

    // Extract raw current chunk data via abstracted filesystem tools
    $incoming_chunk_data = $wp_filesystem->get_contents( $raw_file['tmp_name'] );
    if ( false === $incoming_chunk_data ) {
        return new WP_Error( 'read_fail', __( 'Could not parse incoming data frame.', 'w3mypq' ), array( 'status' => 500 ) );
    }

    // FIX: REPLACED MEMORY ALLOCATION STACK OVERFLOW WITH STREAM APPEND POINTER ON LOCAL DISK
    // Note: Native low-level stream methods are used intentionally because loading large files
    // into memory via $wp_filesystem->get_contents() breaks the PHP memory_limit threshold on the server.
    $mode = ( 0 === $chunk_index ) ? 'wb' : 'ab';
    $file_handle = @fopen( $staging_file, $mode );

    if ( ! $file_handle ) {
      return new WP_Error( 'write_fail', __( 'Staging assembly pipeline failure.', 'w3mypq' ), array( 'status' => 500 ) );
    }
    @fwrite( $file_handle, $incoming_chunk_data );
    @fflush( $file_handle ); // Force-writes the buffer directly to disk immediately
    @fclose( $file_handle );

    // Clear the current transient chunk workspace footprint cleanly
    $wp_filesystem->delete( $raw_file['tmp_name'] );

    // Reconstruct File System Object Upon Final Segment Arrival
    if ( $chunk_index === ( $total_chunks - 1 ) ) {
        if ( ! file_exists( $vault_path ) ) {
            wp_mkdir_p( $vault_path );
            $wp_filesystem->put_contents( $vault_path . '/.htaccess', "Deny from all" );
        }

        $token          = wp_generate_password( 32, false );
        $filename       = 'msg_' . time() . '_' . wp_generate_password( 8, false ) . '.txt';
        $destination    = $vault_path . '/' . $filename;
        $file_base_name = pathinfo( $filename, PATHINFO_FILENAME );
        $current_user   = wp_get_current_user();
        $uid            = $current_user->ID;

        if ( $wp_filesystem->move( $staging_file, $destination, true ) ) {

            // Forcefully deletes the temporary staging part file from disk
            $wp_filesystem->delete( $staging_file );

           // --- START CONSOLIDATED STORAGE TRACKING LOG ---
            if ( $uid > 0 ) {
                // FIXED: Size was pre-allocated on Chunk 0
                // We keep this structure untouched to log information or allow system filtering hooks.
                $final_assembled_file_size_bytes = @filesize( $destination );
            }
            // --- END CONSOLIDATED STORAGE TRACKING LOG ---

            // Is $this->w3mypq_opt data mapping array is valid before checking the index? Fallback to 48
            $retention_hours = ( ! empty( $this->w3mypq_opt['file_retention'] ) ) ? absint( $this->w3mypq_opt['file_retention'] ) : 48;
            $expiration_seconds = $retention_hours * HOUR_IN_SECONDS;

            // Replaced update_option with dynamic transient key (36 characters total length)
            set_transient( 'w3mypq_token_' . $file_base_name, $token, $expiration_seconds );

           if (strpos($permalink, '?') !== false) {
                $raw_link = $permalink . "&".$this->w3mypq_opt['var_download_name']."=$filename&".$this->w3mypq_opt['var_key_name']."=$token&sid=" .$uid;
            } else {
                if (substr($permalink, -1) !== '/') {
                    $permalink = $permalink . '/';
                }
                $raw_link = $permalink . "?".$this->w3mypq_opt['var_download_name']."=$filename&".$this->w3mypq_opt['var_key_name']."=$token&sid=" .$uid;
            }

            $download_link = wp_nonce_url( $raw_link, 'w3_download_action' );

            return rest_ensure_response( array(
                'success'       => true,
                'message'       => 'Encrypted file fully reconstructed inside vault!',
                'download_link' => esc_url_raw( $download_link ),
            ) );
        }

       return new WP_Error( 'assembly_fail', __( 'Assembled asset transfer failed.', 'w3mypq' ), array( 'status' => 500 ) );
    }

    // Keep intermediate chunks processing response active
    return rest_ensure_response( array(
        'success' => true,
        'message' => sprintf( 'Chunk %d received successfully.', $chunk_index ),
    ) );
}



public function get_wp_users( $request ) {

    // Context-specific sanitization for structural search strings
    $search_term = sanitize_text_field( $request->get_param( 'search' ) );

    $args = array(
        'fields' => array( 'ID', 'display_name' ),
        'number' => 8,
        'meta_query' => array(
            array(
                'key'     => 'w3mypq_public_mlkem',
                'value'   => '',
                'compare' => '!=',
            ),
        ),
    );

    if ( ! empty( $search_term ) ) {
        // Safe wildcards combined with the properly sanitized text string
        $args['search']         = '*' . $search_term . '*';
        $args['search_columns'] = array( 'display_name', 'user_email' );
    }

    $users = get_users( $args );
    return new WP_REST_Response( $users, 200 );
}


 public function get_bulk_public_keys( $request ) {

    $uidsAry = $request->get_param( 'uidsAry' );

    //  Add translation formatting capability to response blocks
    if ( ! is_array( $uidsAry ) ) {
        return new WP_Error( 'invalid_data', __( 'uids must be an array', 'w3mypq' ), array( 'status' => 400 ) );
    }

    // Fetch user preferences, falling back safely to 10 if empty
    $max_allowed_recipients = (! empty( $this->w3mypq_opt['max_recipients'] ) ) ? absint( $this->w3mypq_opt['max_recipients'] ) : 10;

    if ( count( $uidsAry ) > $max_allowed_recipients ) {
        $uidsAry = array_slice( $uidsAry, 0, $max_allowed_recipients );
    }

    $uids    = array_map( 'absint', $uidsAry );
    $results = array();

    foreach ( $uids as $i ) {
        if ( empty( $i ) ) {
            continue;
        }

        $user = get_user_by( 'ID', $i );

        if ( $user ) {
            $key = get_user_meta( $user->ID, 'w3mypq_public_mlkem', true );

            if ( $key ) {
                // Ensure output blocks are safely passed as string sequences
                $results[] = sanitize_textarea_field( $key );
            }
        }
    }

    return new WP_REST_Response( $results, 200 );
 }


# ADMINISTRATION SIDE CODE


    public function w3mypq_add_settings_page() {
        add_options_page(
            __( 'w3myPQ Settings', 'w3mypq' ),
            __( 'w3myPQ', 'w3mypq' ),
            'manage_options',
            'w3mypq-settings',
            array( $this, 'w3mypq_render_settings_page' ) // FIX: Converted to class array target
        );
    }

    /**
     * Register Settings, Sections, and Fields
     */
  public function w3mypq_register_settings() {
        register_setting(
            'w3mypq_settings_group',
            'w3mypq_options',
            array(
                'sanitize_callback' => array( $this, 'w3mypq_sanitize_settings' ),
                 'default'         => array(
                 'max_upload_size' => '2',
                 'allowed_roles'   => array( 'administrator' ),
                 'file_retention'  => '48',
                 'max_recipients'  => '10' // Safe default fallback of 10 recipients
                )
            )
        );

        add_settings_section(
            'w3mypq_main_section',
            __( 'Configure the encryption module', 'w3mypq' ),
            array( $this, 'w3mypq_section_text_callback' ),
            'w3mypq-settings'
        );

        // Max Upload Size
        add_settings_field(
            'w3mypq_max_upload_size_field',
            __( 'Max Encrypted File Size (MB)', 'w3mypq' ),
            array( $this, 'w3mypq_max_upload_size_render' ),
            'w3mypq-settings',
            'w3mypq_main_section'
        );

        add_settings_field(
          'w3mypq_daily_quota_field',
          __( 'Daily User Upload Quota (MB)', 'w3mypq' ),
          array( $this, 'w3mypq_daily_quota_render' ),
          'w3mypq-settings',
          'w3mypq_main_section'
        );

        // Allowed User Groups / Roles
        add_settings_field(
            'w3mypq_allowed_roles_field',
            __( 'Allowed User Groups', 'w3mypq' ),
            array( $this, 'w3mypq_allowed_roles_render' ),
            'w3mypq-settings',
            'w3mypq_main_section'
        );

        add_settings_field(
            'w3mypq_file_retention_field',
            __( 'File Retention Period (Hours)', 'w3mypq' ),
            array( $this, 'w3mypq_file_retention_render' ),
            'w3mypq-settings',
            'w3mypq_main_section'
        );

        add_settings_field(
           'w3mypq_max_recipients_field',
           __( 'Maximum Recipients per File', 'w3mypq' ),
           array( $this, 'w3mypq_max_recipients_render' ),
           'w3mypq-settings',
           'w3mypq_main_section'
        );

       // Add the new Vault Page URL Field
        add_settings_field(
          'w3mypq_vault_url_field',
          __( 'Page URL for BPQ', 'w3mypq' ),
         array( $this, 'w3mypq_vault_url_render' ),
         'w3mypq-settings',
         'w3mypq_main_section'
        );

       // Custom GET Variables Obscurity Section
        add_settings_section(
            'w3mypq_custom_vars_section',
            __( 'Custom GET Variables (Obscurity Settings)', 'w3mypq' ),
            array( $this, 'w3mypq_section_text_custom_vars_callback' ),
            'w3mypq-settings'
        );

        add_settings_field(
            'w3mypq_var_download_field',
            __( 'Custom File Parameter Name', 'w3mypq' ),
            array( $this, 'w3mypq_var_download_render' ),
            'w3mypq-settings',
            'w3mypq_custom_vars_section'
        );

        add_settings_field(
            'w3mypq_var_key_field',
            __( 'Custom Security Token Parameter Name', 'w3mypq' ),
            array( $this, 'w3mypq_var_key_render' ),
            'w3mypq-settings',
            'w3mypq_custom_vars_section'
        );

     # About HSTS (HTTP Strict Transport Security) and a CSP (Content Security Policy)

        // Security Headers Section
        add_settings_section(
            'w3mypq_security_headers_section',
            __( 'Cryptographic Security Headers & Shields', 'w3mypq' ),
            array( $this, 'w3mypq_section_text_security_headers_callback' ),
            'w3mypq-settings'
        );

        add_settings_field(
            'w3mypq_hsts_field',
            __( 'Enable HSTS (Strict Transport Security)', 'w3mypq' ),
            array( $this, 'w3mypq_hsts_render' ),
            'w3mypq-settings',
            'w3mypq_security_headers_section'
        );

        add_settings_field(
            'w3mypq_csp_field',
            __( 'Enable Lockdown Content Security Policy (CSP)', 'w3mypq' ),
            array( $this, 'w3mypq_csp_render' ),
            'w3mypq-settings',
            'w3mypq_security_headers_section'
        );


  }


    public function w3mypq_section_text_custom_vars_callback() {
        echo '<p>' . __( 'Prevents network sniffers from analyzing traffic by using standard, predictable variable names.<br>Disguise cryptographic sharing links to bypass high-level network analysis tools.', 'w3mypq' ) . '</p>';
        echo '<p>' . __( 'Note: Ensure your custom variable names do not conflict with WordPress Reserved Terms or variables used by other plugins.<br>Using reserved terms can cause critical query or routing issues. See Reserved Terms: <a href="https://codex.wordpress.org/Reserved_Terms" target="_blank">WordPress Reserved Terms</a><br> Allowed: <b>a-z, 0-9, underscores _ and hyphens -</b>', 'w3mypq' ) . '</p>';
        echo '<p>' . __( '<b>Note: Changing these settings will invalidate all previously emailed links using the old values.</b>', 'w3mypq' ) . '</p>';

    }

    public function w3mypq_var_download_render() {
        $val = isset( $this->w3mypq_opt['var_download_name'] ) && ! empty( $this->w3mypq_opt['var_download_name'] )
            ? sanitize_text_field( $this->w3mypq_opt['var_download_name'] )
            : 'w3download';

        echo '<input type="text" name="w3mypq_options[var_download_name]" value="' . esc_attr( $val ) . '" class="regular-text" />';
        echo '<p class="description">' . __( 'Replaces the default visible ?w3download= parameter string in sharing links.', 'w3mypq' ) . '</p>';
    }

    public function w3mypq_var_key_render() {
        $val = isset( $this->w3mypq_opt['var_key_name'] ) && ! empty( $this->w3mypq_opt['var_key_name'] )
            ? sanitize_text_field( $this->w3mypq_opt['var_key_name'] )
            : 'key';

        echo '<input type="text" name="w3mypq_options[var_key_name]" value="' . esc_attr( $val ) . '" class="regular-text" />';
        echo '<p class="description">' . __( 'Replaces the default visible &key= parameter string in sharing links.', 'w3mypq' ) . '</p>';
    }



    public function w3mypq_hsts_render() {
        $checked = isset( $this->w3mypq_opt['enable_hsts'] ) && $this->w3mypq_opt['enable_hsts'] ? 'checked="checked"' : '';
        echo '<label><input type="checkbox" name="w3mypq_options[enable_hsts]" value="1" ' . $checked . ' /> ';
        echo esc_html__( 'Enforce absolute HTTPS connections on the server to prevent link-downgrade attacks.', 'w3mypq' ) . '</label>';
    }

    public function w3mypq_csp_render() {
        $checked = isset( $this->w3mypq_opt['enable_csp'] ) && $this->w3mypq_opt['enable_csp'] ? 'checked="checked"' : '';
        echo '<label><input type="checkbox" name="w3mypq_options[enable_csp]" value="1" ' . $checked . ' /> ';
        echo esc_html__( 'Restrict script execution targets strictly to secure local plugin files and Web Workers.', 'w3mypq' ) . '</label>';
    }

        /**
     * Injects hardened HSTS and high-security CSP headers dynamically on active plugin environments.
     * Prevents browser script injection leaks and link downgrades during key exchanges.
     */
    public function w3mypq_inject_defensive_http_headers() {

        // Only trigger headers on SSL secured environments to prevent browser configuration drops
        if ( ! is_ssl() ) {
            return;
        }

        // INJECT HSTS IF ACTIVATED
        if ( ! empty( $this->w3mypq_opt['enable_hsts'] ) ) {
            header( 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' );
        }

        // INJECT VAULT LOCKDOWN CSP IF ACTIVATED
        if ( ! empty( $this->w3mypq_opt['enable_csp'] ) ) {
            // Apply restrictions only to active REST routes or pages executing the vault shortcode
            global $post;
            $is_plugin_rest_route = ( defined( 'REST_REQUEST' ) && REST_REQUEST && isset( $_SERVER['REQUEST_URI'] ) && false !== strpos( $_SERVER['REQUEST_URI'], 'w3mypq/v1' ) );

            if ( $this->should_load() || $is_plugin_rest_route ) {

            // Stripping external emoji CDN vectors
             remove_action( 'wp_head', 'print_emoji_detection_script', 7 );
             remove_action( 'admin_print_scripts', 'print_emoji_detection_script' );
             remove_action( 'wp_print_styles', 'print_emoji_styles' );
             remove_action( 'admin_print_styles', 'print_emoji_styles' );
             remove_filter( 'the_content_feed', 'wp_staticize_emoji' );
             remove_filter( 'comment_text_rss', 'wp_staticize_emoji' );
             remove_filter( 'wp_mail', 'wp_staticize_emoji_for_email' );
              add_filter( 'emoji_svg_url', '__return_false' );

            $csp_rules = array(
                    "default-src 'self'",
                    // DEV ALLOCATION: 'child-src' acts as the fallback for older iOS Safari mobile threads
                    "worker-src 'self' blob:",
                    "child-src 'self' blob:",
                    // Unified pipeline allows Web Worker blob scripts to compile securely on all engines
                    "script-src 'self' 'unsafe-inline' 'unsafe-eval' blob:",
                    "style-src 'self' 'unsafe-inline'",
                    // Keeps absolute custom mobile WebView asset rule active
                    "img-src 'self' data: blob: android-webview-video-pickle:",
                    "media-src 'self' data:",
                    "frame-ancestors 'self'",
                    "object-src 'none'",
                    "base-uri 'self'"
                );

                header( 'Content-Security-Policy: ' . implode( '; ', $csp_rules ) );
                header( 'X-Frame-Options: SAMEORIGIN' );
                header( 'X-Content-Type-Options: nosniff' );
            }
        }
    }

    public function w3mypq_section_text_security_headers_callback() {
     echo '<p>' . esc_html__( 'These options inject high-security instructions directly into your visitors web browsers (it only fires when the w3myPQ tool page is loaded) transforming standard web connections into fortified cryptographic terminals while protecting active file transmissions.', 'w3mypq' ) . '</p>';
     echo '<p>' . esc_html__( 'Test the tool on the front-end after activating these options:', 'w3mypq' ) . '</p>';
    }

    public function w3mypq_section_text_callback() {
     echo '<p>' . esc_html__( 'Options:', 'w3mypq' ) . '</p>';
    }

    /**
     * Render Fields
     */
    public function w3mypq_max_upload_size_render() {
        $val = isset( $this->w3mypq_opt['max_upload_size'] ) ? $this->w3mypq_opt['max_upload_size'] : '10';

        echo '<input type="number" name="w3mypq_options[max_upload_size]" value="' . esc_attr( $val ) . '" min="1" step="1" class="small-text" /> ';
        echo '<span class="description">' . esc_html__( 'Specify the maximum allowable encrypted file size in Megabytes (MB) that will be stored on the server.', 'w3mypq' ) . '</span>';
    }

    public function w3mypq_allowed_roles_render() {

        $allowed_roles = isset( $this->w3mypq_opt['allowed_roles'] ) && is_array( $this->w3mypq_opt['allowed_roles'] ) ? $this->w3mypq_opt['allowed_roles'] : array();

        // Get all available WordPress roles
        $wp_roles = wp_roles()->get_names();

        echo '<fieldset>';
        foreach ( $wp_roles as $role_key => $role_name ) {
            $checked = in_array( $role_key, $allowed_roles ) ? 'checked="checked"' : '';
            echo '<label style="display:block; margin-bottom:5px;">';
            echo '<input type="checkbox" name="w3mypq_options[allowed_roles][]" value="' . esc_attr( $role_key ) . '" ' . $checked . ' /> ';
            echo esc_html( translate_user_role( $role_name ) );
            echo '</label>';
        }

        $guest_checked = in_array( 'guest', $allowed_roles, true ) ? 'checked="checked"' : '';
        echo '<label style="display:block; margin-bottom:5px; font-weight: bold;">';
        echo '<input type="checkbox" name="w3mypq_options[allowed_roles][]" value="guest" ' . $guest_checked . ' /> ';
        echo esc_html__( 'Public Guests (Logged-Out Visitors): Not allowed to save files or add recipients. Enabling this option allows all groups.', 'w3mypq' );
        echo '</label>';

        echo '</fieldset>';
    }

    /**
     * Data Sanitization & Validation
     */
    public function w3mypq_sanitize_settings( $input ) {
        $sanitized = array();

        // Sanitize Max Upload Size (must be a positive integer)
        if ( isset( $input['max_upload_size'] ) ) {
          $sanitized['max_upload_size'] = absint( $input['max_input_size'] ?? $input['max_upload_size'] );
        }

        if ( isset( $input['daily_quota'] ) ) {
         $sanitized['daily_quota'] = absint( $input['daily_quota'] );
        }

        // Sanitize Allowed Roles (must map to valid registered roles)
        $sanitized['allowed_roles'] = array();
       if ( isset( $input['allowed_roles'] ) && is_array( $input['allowed_roles'] ) ) {
        $valid_roles = wp_roles()->get_names();
        foreach ( $input['allowed_roles'] as $role ) {
            // Allow 'guest', if it set, to pass through the security filter array successfully
            if ( 'guest' === $role || array_key_exists( $role, $valid_roles ) ) {
              $sanitized['allowed_roles'][] = sanitize_key( $role );
            }
        }
       }

        if ( isset( $input['file_retention'] ) ) {
         $sanitized['file_retention'] = absint( $input['file_retention'] );
        }

        if ( isset( $input['max_recipients'] ) ) {
         $sanitized['max_recipients'] = absint( $input['max_recipients'] );
        }

        $sanitized['enable_hsts'] = (isset( $input['enable_hsts'] ) && $input['enable_hsts'] > 0) ? 1 : 0;
        $sanitized['enable_csp']  = (isset( $input['enable_csp'] ) && $input['enable_csp'] > 0) ? 1 : 0;

        // Sanitize the Vault Page URL
        if ( isset( $input['vault_url'] ) ) {
         $sanitized['vault_url'] = esc_url_raw( trim( $input['vault_url'] ) );
        }

        // --- SANITIZE CUSTOM FILE PARAMETER NAME ---
        if (isset($input['var_download_name'])) {
            $clean_download = trim($input['var_download_name']);
            // Verify it contains strictly alphanumeric characters, underscores, or hyphens
            if (preg_match('/^[a-zA-Z0-9_-]+$/', $clean_download)) {
                $sanitized['var_download_name'] = sanitize_key($clean_download);
            } else {
                $sanitized['var_download_name'] = 'w3download';
            }
        }

        // --- SANITIZE CUSTOM SECURITY TOKEN PARAMETER NAME ---
        if (isset($input['var_key_name'])) {
            $clean_key = trim($input['var_key_name']);
            // Verify it contains strictly alphanumeric characters, underscores, or hyphens
            if (preg_match('/^[a-zA-Z0-9_-]+$/', $clean_key)) {
                $sanitized['var_key_name'] = sanitize_key($clean_key);
            } else {
                $sanitized['var_key_name'] = 'key';
            }
        }

        if (isset($input['shield_admin_profile'])) {

          $sanitized['shield_admin_profile'] = intval($input['shield_admin_profile']);
        }

        if (isset($input['shield_admin_profile_all_users'])) {

          $sanitized['shield_admin_profile_all_users'] = intval($input['shield_admin_profile_all_users']);
        }


        return $sanitized;
    }

    /**
     * Render Form Wrap
     */
    public function w3mypq_render_settings_page() {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }

        // Query the calculated human-readable vault capacity footprint metrics
        $total_vault_storage_used = $this->w3mypq_get_total_vault_size();
        ?>
        <div class="wrap">
            <h1><?php echo esc_html( get_admin_page_title() ); ?></h1>

            <!-- VAULT STORAGE METRICS SUMMARY CARD OVERVIEW -->
            <div class="w3mypq-stats-card" style="background: #fff; border-left: 4px solid #22c55e; border-top: 1px solid #ccd0d4; border-right: 1px solid #ccd0d4; border-bottom: 1px solid #ccd0d4; padding: 15px 20px; max-width: 600px; margin: 20px 0; border-radius: 0 4px 4px 0; box-shadow: 0 1px 1px rgba(0,0,0,.04); display: flex; align-items: center; justify-content: space-between;">
                <div>
                    <h3 style="margin: 0 0 5px 0; font-size: 14px; color: #50575e; text-transform: uppercase; letter-spacing: 0.5px;">
                        <?php esc_html_e( 'Total Encrypted Vault Space Used (updated every 5 min)', 'w3mypq' ); ?>
                    </h3>
                    <div style="font-size: 28px; font-weight: 700; color: #1d2327; font-family: monospace; line-height: 1.2;">
                        <?php echo esc_html( $total_vault_storage_used ); ?>
                    </div>
                </div>
            </div>

            <form action="options.php" method="post">
                <?php
                settings_fields( 'w3mypq_settings_group' );
                do_settings_sections( 'w3mypq-settings' );
                submit_button();
                ?>
            </form>

          <hr style="margin: 40px 0 20px 0; border: 0; border-top: 1px solid #ccc;" />
            <div class="w3mypq-reset-card" style="background: #fff; border: 1px solid #ccd0d4; padding: 20px; max-width: 600px; border-radius: 4px; box-shadow: 0 1px 1px rgba(0,0,0,.04);">
                <h3 style="color: #d63638; margin-top: 0;"><?php esc_html_e( 'Vault Module Maintenance Tools', 'w3mypq' ); ?></h3>
                <p class="description" style="margin-bottom: 20px;">
                    <?php esc_html_e( 'Execute targeted administrative cleanup routines on the server vault storage footprint.', 'w3mypq' ); ?>
                </p>

                <form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post">
                    <!-- Target action route mapping parameter -->
                    <input type="hidden" name="action" value="w3mypq_execute_vault_purge" />
                    <?php wp_nonce_field( 'w3mypq_purge_action_nonce', 'w3_purge_nonce' ); ?>

                    <!-- ACTION BUTTON 1: PURGE STORAGE FILES & DAILY QUOTAS ONLY (SAFE FOR KEYS) -->
                    <div style="margin-bottom: 25px; padding: 12px; background: #f6f7f7; border-left: 4px solid #3b82f6;">
                        <p style="margin: 0 0 10px 0; font-weight: 600;"><?php esc_html_e( 'Clean Storage Vault & Reset Quotas', 'w3mypq' ); ?></p>
                        <p class="description" style="margin: 0 0 10px 0;"><?php esc_html_e( 'Deletes all uploaded files, temporary staging files, download tracking codes, and resets user daily upload quota limits. Users keys are untouched.', 'w3mypq' ); ?></p>
                        <input type="submit" name="w3_purge_scope_files_only" class="button button-secondary" value="<?php esc_attr_e( 'Delete Files & Reset Quotas Only', 'w3mypq' ); ?>" onclick="return confirm('<?php esc_attr_e( 'Are you sure you want to clear all storage files and quota counters? Users public keys will be saved.', 'w3mypq' ); ?>');" />
                    </div>

                    <!-- ACTION BUTTON 2: FULL RESET (WIPES EVERYTHING INCLUDING KEYS) -->
                    <div style="padding: 12px; background: #fff5f5; border-left: 4px solid #d63638;">
                        <p style="margin: 0 0 10px 0; font-weight: 600; color: #d63638;"><?php esc_html_e( 'Total Reset (Wipe Everything)', 'w3mypq' ); ?></p>
                        <p class="description" style="margin: 0 0 10px 0;"><?php esc_html_e( 'Deletes all files, clears quotas, and permanently drops all stored public cryptographic keys (ML-KEM & ML-DSA) from user profiles.', 'w3mypq' ); ?></p>
                        <input type="submit" name="w3_purge_scope_total_wipe" class="button button-link-delete" style="color: #d63638; font-weight: 600;" value="<?php esc_attr_e( 'Wipe Everything (Including User Keys)', 'w3mypq' ); ?>" onclick="return confirm('<?php esc_attr_e( 'CRITICAL WARNING: This completely wipes all files and drops ALL user cryptographic keys from the database. This action cannot be undone. Proceed?', 'w3mypq' ); ?>');" />
                    </div>
                </form>
            </div>

        </div>
        <?php
    }


    public function w3mypq_file_retention_render() {

        $val = isset( $this->w3mypq_opt['file_retention'] ) ? absint( $this->w3mypq_opt['file_retention'] ) : '48';

        echo '<input type="number" name="w3mypq_options[file_retention]" value="' . esc_attr( $val ) . '" min="1" step="1" class="small-text" /> ';
        echo '<span class="description">' . esc_html__( 'How many hours encrypted files should be kept before the daily cron task purges them completely from the server.', 'w3mypq' ) . '</span>';
    }

    public function w3mypq_max_recipients_render() {

        $val = isset( $this->w3mypq_opt['max_recipients'] ) ? absint( $this->w3mypq_opt['max_recipients'] ) : '10';

        echo '<input type="number" name="w3mypq_options[max_recipients]" value="' . esc_attr( $val ) . '" min="1" max="100" step="1" class="small-text" /> ';
        echo '<span class="description">' . esc_html__( 'Maximum allowable recipients per encrypted file entry to protect server email queues.', 'w3mypq' ) . '</span>';
    }

    public function w3mypq_daily_quota_render() {

        // Default to a safe baseline allocation footprint parameter fallback of 100MB
        $val = isset( $this->w3mypq_opt['daily_quota'] ) ? absint( $this->w3mypq_opt['daily_quota'] ) : 100;

        echo '<input type="number" name="w3mypq_options[daily_quota]" value="' . esc_attr( $val ) . '" min="1" step="1" class="small-text" /> ';
        echo '<span class="description">' . esc_html__( 'Max total MB an authenticated user can upload per 24 hours.', 'w3mypq' ) . '</span>';
    }

     /**
     * Core administrative pipeline to wipe out storage files and database profile keys on demand.
     */
    public function w3mypq_handle_vault_purge_action() {
        // Strict administrative capability lookup
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die( esc_html__( 'Security error: You do not have permission to execute this operation.', 'w3mypq' ), 403 );
        }

        if ( ! isset( $_POST['w3_purge_nonce'] ) || ! wp_verify_nonce( $_POST['w3_purge_nonce'], 'w3mypq_purge_action_nonce' ) ) {
            wp_die( esc_html__( 'Security validation failure. Session expired.', 'w3mypq' ), 403 );
        }

        global $wpdb;
        $o_table = $wpdb->prefix . 'options';

        // Check if a Total Factory Reset was explicitly requested
        $is_total_wipe = isset( $_POST['w3_purge_scope_total_wipe'] );

        if ( $is_total_wipe ) {
            // Drop public profile keys ONLY if Option B was selected
            $u_table = $wpdb->prefix . 'usermeta';
            $wpdb->query( $wpdb->prepare( "DELETE FROM $u_table WHERE meta_key = %s", 'w3mypq_public_mlkem' ) );
            $wpdb->query( $wpdb->prepare( "DELETE FROM $u_table WHERE meta_key = %s", 'w3mypq_public_mldsa' ) );
        }

        // Always clear out download tokens, transient tracking blocks, and quotas
        $wpdb->query( "DELETE FROM $o_table WHERE option_name REGEXP 'w3mypq_token_msg' OR option_name REGEXP '_transient_w3mypq_' OR option_name REGEXP '_transient_timeout_w3mypq_'" );

        delete_transient( 'w3mypq_total_vault_size_cache' );

        // FILESYSTEM CLEANUP: Always empty the vault and staging folders
        require_once ABSPATH . 'wp-admin/includes/file.php';

        if ( WP_Filesystem() ) {
            global $wp_filesystem;

            $upload_dir   = wp_upload_dir();
            $staging_path = $upload_dir['basedir'] . '/w3mypq_staging';
            $vault_path   = $upload_dir['basedir'] . '/w3mypq_vault';

            if ( $wp_filesystem->is_dir( $staging_path ) ) {
                $wp_filesystem->delete( $staging_path, true );
            }

            if ( $wp_filesystem->is_dir( $vault_path ) ) {
                $wp_filesystem->delete( $vault_path, true );
            }
        }

        // Return back to options-general panel view with status messages
        $status_flag = $is_total_wipe ? 'wipe_success' : 'files_success';
        wp_safe_redirect( add_query_arg( array( 'page' => 'w3mypq-settings', 'w3_purged' => $status_flag ), admin_url( 'options-general.php' ) ) );
        exit;
    }

    public function w3mypq_vault_url_render() {
      // Fall back to home_url() if the option has not been configured yet
      $val = isset( $this->w3mypq_opt['vault_url'] ) ? esc_url( $this->w3mypq_opt['vault_url'] ) : home_url( '/' );

      echo '<input type="url" name="w3mypq_options[vault_url]" value="' . esc_attr( $val ) . '" class="regular-text code" placeholder="https://example.com/my_page/" /> ';
      echo '<p class="description">' . __( 'Note: <b>Leave this setting blank to disable the BPQ endpoint.</b>', 'w3mypq' ) . '</p>';
      echo '<p class="description">' . __( 'Note: Setting this value is mandatory if you and your users are utilizing the <a href="https://www.axew3.com/w3/bennypq/" target="_blank">BPQ standalone as HTML client</a> to share ghost files.', 'w3mypq' ) . '</p>';
      echo '<p class="description">' . __( 'Specify the exact, absolute URL of the page where you deployed the <b>[w3mypq_short]</b> shortcode. This URL will be used to structure all email download links. Ex: https://mysite.com/sample-page/', 'w3mypq' ) . '</p>';
      //echo '<p class="description">' . __( 'This URL will be used to structure all email download links. Ex: https://mysite.com/sample-page/', 'w3mypq' ) . '</p>';
      echo '<p class="description">' . __( 'Note: Permalinks <b>must not be set to "Plain" for BPQ file sharing to work.</b>', 'w3mypq' ) . '</p>';

    }

# END ADMINISTRATION SIDE CODE


# COMMON HELPERS

    /**
     * Extracts, sanitizes, and verifies a PQ Public key string strictly from within boundaries.
     * If no boundaries are detected, evaluates the raw text directly against size requirements.
     *
     * @param string $raw_key The raw clipboard block input pasted by the user.
     * @param string $algo    The specific target slot algorithm type ('mlkem' or 'mldsa').
     * @return string|false   Cleansed alphanumeric string if dimension match passes, false otherwise.
     */

    private function w3mypq_sanitize_and_verify_pq_key( $raw_key, $algo = 'mlkem' ) {
        if ( empty( $raw_key ) ) {
            return '';
        }

        // Look for keywords regardless of surrounding dashes or whitespace
        $boundary_regex = '/-*\s*BEGIN PUBLIC KEY\s*-*\s*(.*?)\s*-*\s*END PUBLIC KEY\s*-*/si';

        if ( preg_match( $boundary_regex, $raw_key, $matches ) ) {
            // Found boundaries: Extract only the internal text trapped between them
            $extracted_content = $matches[1];
        } else {
            // No boundaries found: Block immediately if a raw private key leak threat is caught
            if ( stripos( $raw_key, 'PRIVATE KEY' ) !== false ) {
                return false; // ? Private key leakage threat detected
            }
            // Safe: Treat the entire input stream as the raw key string package
            $extracted_content = $raw_key;
        }

        // Completely wipe spaces, newlines, carriage returns, or junk tabs
        $search_patterns = array( '/\r/', '/\n/', '/\s/' );
        $clean_key = preg_replace( $search_patterns, '', trim( $extracted_content ) );

        // Dimension lock
        $string_length = strlen( $clean_key );
        $is_hex = ctype_xdigit( $clean_key );

        if ( ! $is_hex ) {
            return false; // Enforce pure hex alphanumeric configurations
        }

        // Force strict character allocations based on the target profile input slot
        if ( 'mlkem' === $algo ) {
            // ML-KEM-1024 must be exactly 3,136 characters long.
            if ( 3136 === $string_length ) {
                return strtolower( $clean_key );
            }
        } elseif ( 'mldsa' === $algo ) {
            // ML-DSA-87 must be exactly 5,184 characters long.
            if ( 5184 === $string_length ) {
                return strtolower( $clean_key );
            }
        }

        return false; // Length mismatch: Key dimension is invalid
    }


    /**
     * Calculates the total storage footprint size of the encrypted vault folder.
     * Caches the calculation for 5 minutes using transients to preserve server performance.
     *
     * @return string Human-readable calculated vault size (e.g., "45.2 MB").
     */
    public function w3mypq_get_total_vault_size() {
        $cache_key = 'w3mypq_total_vault_size_cache';
        $cached_size = get_transient( $cache_key );

        // If the size is already calculated and cached in RAM, return it instantly
        if ( false !== $cached_size ) {
            return $cached_size;
        }

        $upload_dir = wp_upload_dir();
        $vault_path = $upload_dir['basedir'] . '/w3mypq_vault';
        $total_bytes = 0;

        if ( is_dir( $vault_path ) ) {
            $dir_iterator = new RecursiveDirectoryIterator( $vault_path, RecursiveDirectoryIterator::SKIP_DOTS );
            $file_iterator = new RecursiveIteratorIterator( $dir_iterator );

            foreach ( $file_iterator as $file ) {
                if ( $file->isFile() && '.htaccess' !== $file->getFilename() ) {
                    $total_bytes += $file->getSize();
                }
            }
        }

        // Format the raw bytes into a clean translatable human string (e.g., size_format)
        $formatted_size = ( $total_bytes > 0 ) ? size_format( $total_bytes, 2 ) : '0 Bytes';

        // Cache the formatted string footprint for 5 minutes (300 seconds)
        set_transient( $cache_key, $formatted_size, 5 * MINUTE_IN_SECONDS );

        return $formatted_size;
    }


/*************

 ----------- Server shield - ONLY - code START

*************/


// Registers the separate "w3myPQ Server Shield" options page under Settings

public function w3mypq_register_server_shield_page() {
    add_submenu_page(
        'options-general.php',                    // Parent menu slug (Settings)
        __('w3myPQ Server Shield', 'w3mypq'),     // Page Title
        __('w3myPQ Server Shield', 'w3mypq'),     // Menu Title
        'manage_options',                         // Admin capability requirement
        'w3mypq-server-shield',                   // Page URL slug
        array($this, 'w3mypq_render_shield_page') // Render method callback
    );
}

/**
 * Renders the configuration UI for the Server Shield Panel
 */
public function w3mypq_render_shield_page() {
    if (!current_user_can('manage_options')) {
        return;
    }

    // Process option saves exclusively to our dedicated option row
    if (isset($_POST['w3mypq_save_shield_settings']) && check_admin_referer('w3mypq_shield_nonce_action', 'w3mypq_shield_nonce')) {
        $this->w3mypq_opt_shield['shield_active']        = isset($_POST['shield_active']) ? 1 : 0;
        $this->w3mypq_opt_shield['shield_public_key']    = isset($_POST['shield_public_key']) ? sanitize_textarea_field(preg_replace('/[^a-fA-F0-9]/', '', $_POST['shield_public_key'])) : '';
        $this->w3mypq_opt_shield['shield_admin_profile'] = isset($_POST['shield_admin_profile']) ? 1 : 0;
        $this->w3mypq_opt_shield['shield_admin_profile_all_users'] = isset($_POST['shield_admin_profile_all_users']) ? 1 : 0;


        // Save using the isolated database token key row
        update_option('w3mypq_server_shield', $this->w3mypq_opt_shield);
        echo '<div class="updated"><p>' . __('Server Shield core infrastructure settings securely locked in isolated vault.', 'w3mypq') . '</p></div>';
    }

    $shield_enabled = !empty($this->w3mypq_opt_shield['shield_active']) ? $this->w3mypq_opt_shield['shield_active'] : 0;
    $stored_public  = !empty($this->w3mypq_opt_shield['shield_public_key']) ? $this->w3mypq_opt_shield['shield_public_key'] : '';
    $challenge_text = !empty($this->w3mypq_opt_shield['shield_challenge']) ? $this->w3mypq_opt_shield['shield_challenge'] : '';

    // Generate an immutable static challenge anchor if it doesn't exist inside the isolated scope yet
    if (empty($challenge_text)) {
        $challenge_text = wp_generate_password(32, false);
        $this->w3mypq_opt_shield['shield_challenge'] = $challenge_text;
        update_option('w3mypq_server_shield', $this->w3mypq_opt_shield);
    }
    ?>
    <div class="wrap" style="max-width: 800px; margin-top: 20px;">
        <h1>&#128737;&#65039; <?php _e('w3myPQ Ghost Rider', 'w3mypq'); ?></h1>
        <h2><?php _e('Server Shield Panel', 'w3mypq'); ?></h1>
        <p class="description">
            <?php _e('Deploys client-side, on-the-fly ML-DSA signature handshakes to insulate your host disk from unauthorized modifications, template writes, or core exploits.<br>This is an <b>experimental</b><br>but effective use of post-quantum cryptographic libraries that perform handshakes before allowing critical server operations.<br><b>Test all active WordPress plugin features after enabling this option.</b>', 'w3mypq'); ?>
        </p>

        <form method="POST" action="">
            <?php wp_nonce_field('w3mypq_shield_nonce_action', 'w3mypq_shield_nonce'); ?>

            <table class="form-table" role="presentation">
                <tbody>
                    <tr>
                        <th scope="row"><label for="shield_active"><?php _e('Enable PQ Challenge Guard', 'w3mypq'); ?></label></th>
                        <td>
                            <input type="checkbox" id="shield_active" name="shield_active" value="1" <?php checked($shield_enabled, 1); ?>>
                            <p class="description"><?php _e('Active cryptographic path interception across sensitive core update loops.', 'w3mypq'); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label><?php _e('Permanent Challenge Base', 'w3mypq'); ?></label></th>
                        <td>
                            <code style="padding: 6px 10px; background: #e0e7ff; color: #312e81; border-radius: 4px; font-weight: 600; display: inline-block; font-family: monospace; font-size: 13px;"><?php echo esc_html($challenge_text); ?></code>
                            <p class="description"><?php _e('This internal fixed string will be fed into the frontend signature loop to verify keys.', 'w3mypq'); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="shield_public_key"><?php _e('ML-DSA Public Anchor (HEX)', 'w3mypq'); ?></label></th>
                        <td>
                            <textarea id="shield_public_key" name="shield_public_key" rows="6" class="large-text code" placeholder="<?php _e('Paste the shared public ML-DSA hex string here...', 'w3mypq'); ?>"><?php echo esc_textarea($stored_public); ?></textarea>
                            <p class="description"><?php _e('The <b>ML-DSA Public Key</b> anchor (generated using w3myPQ or BPQ (\'Get keys\' screen) for this scope and pasted here without boundaries) is used explicitly by admins for validation routines. <br><b>Important:</b> Note that authorizing tasks will require providing the corresponding ML-DSA Private Key. Consequently, admins must possess this Private Key or disable the tool before operating within the WordPress admin dashboard.<br>You can disable this until you are operating as an admin, then re-enable it when you are no longer performing WordPress admin update tasks or manual installations.', 'w3mypq'); ?></p>
                        </td>
                    </tr>
                    <tr>
                      <th scope="row"><label for="shield_admin_profile"><?php _e('Protect Admin Profiles', 'w3mypq'); ?></label></th>
                       <td>
                        <p class="description"><input type="checkbox" id="shield_admin_profile" name="shield_admin_profile" value="1" <?php checked(!empty($this->w3mypq_opt_shield['shield_admin_profile']), 1); ?>><?php _e(' Require an ML-DSA challenge when updating user\'s profiles (profile.php or user-edit.php). <b>Note that if this option is not enabled</b>, the \'ML-DSA challenge when updating profile for all users\' will not be triggered, even if it is active.', 'w3mypq'); ?></p>
                        <p class="description"><input type="checkbox" id="shield_admin_profile_all_users" name="shield_admin_profile_all_users" value="1" <?php checked(!empty($this->w3mypq_opt_shield['shield_admin_profile_all_users']), 1); ?>><?php _e(' Require an ML-DSA challenge when updating profile for all users.<br>This will not be triggered if the above option is disabled.', 'w3mypq'); ?></p>
                       </td>
                   </tr>

                </tbody>
            </table>

            <?php submit_button(__('Lock Shield Configuration', 'w3mypq'), 'primary', 'w3mypq_save_shield_settings'); ?>
        </form>
    </div>
    <?php
}

private function w3mypq_verify_shield_private_key() {
    if (!isset($_POST['w3mypq_shield_signature']) || empty($_POST['w3mypq_shield_signature'])) {
        return false;
    }

    // SHORT-LIVED BYPASS WINDOW: Check if the administrator authorized an action within the last 5 seconds

    $last_auth_time = isset($this->w3mypq_opt_shield['last_auth_timestamp']) ? intval($this->w3mypq_opt_shield['last_auth_timestamp']) : 0;

    // If the time diff is less than 5 seconds, let the concurrent AJAX chain pass automatically!
    if (time() - $last_auth_time <= 5) {
        return true;
    }

    $stored_public_key = isset($this->w3mypq_opt_shield['shield_public_key']) ? $this->w3mypq_opt_shield['shield_public_key'] : '';
    $challenge_text    = isset($this->w3mypq_opt_shield['shield_challenge']) ? $this->w3mypq_opt_shield['shield_challenge'] : '';

    if (empty($stored_public_key) || empty($challenge_text)) {
        error_log("w3myPQ Shield Setup Failure: Missing public key anchor or challenge base.");
        return false;
    }

    $incoming_signature = sanitize_text_field($_POST['w3mypq_shield_signature']);

    try {
        $clean_pub_hex = trim(preg_replace('/[^a-fA-F0-9]/', '', $stored_public_key));
        $clean_sig_hex = trim(preg_replace('/[^a-fA-F0-9]/', '', $incoming_signature));

        if (strlen($clean_sig_hex) > 9254) {
            $clean_sig_hex = substr($clean_sig_hex, 0, 9254);
        }

        $bin_public_key = hex2bin($clean_pub_hex);
        $bin_signature  = hex2bin($clean_sig_hex);

        if (!$bin_public_key || !$bin_signature) {
            error_log("w3myPQ Shield Data Error: Hexadecimal binary parsing failed.");
            return false;
        }

        $signature_context = "w3mypq-shield-sig-v1";

        $is_valid = \ParagonIE\PQCrypto\Compat::mldsa87_verify(
            $bin_public_key,
            $bin_signature,
            $challenge_text,
            $signature_context
        );

        if ($is_valid) {
            // RECORD SUCCESS TIMESTAMP: Saves the exact microtime to authorize concurrent sequential AJAX hooks
            $this->w3mypq_opt_shield['last_auth_timestamp'] = time();

            // Rotate the server challenge immediately to break replay exploits
            $this->w3mypq_opt_shield['shield_challenge'] = wp_generate_password(32, false);
            update_option('w3mypq_server_shield', $this->w3mypq_opt_shield);
            return true;
        } else {
            error_log("w3myPQ Shield Handshake Denied: Post-quantum validation failed.");
        }

    } catch (\Exception $e) {
        error_log("w3myPQ Shield Cryptographic Exception: " . $e->getMessage());
        return false;
    }

    return false;
}

/**
 * Evaluates whether the incoming server request matches a protected
 * high-security action that requires an administrative ML-DSA signature.
 *
 * @return bool True if the action must be intercepted by the shield overlay, false otherwise.
 */

private function w3mypq_is_action_protected() {

    if ( !is_admin() OR empty($this->w3mypq_opt_shield['shield_admin_profile']) ) {
        return false;
    }

    if ( isset( $_REQUEST['pagename'] ) || isset( $_REQUEST['page'] ) ) {
     $target_param = $_REQUEST['pagename'] ?? $_REQUEST['page'];
      if ( is_string( $target_param ) && ( strpos( $target_param, '../' ) !== false || strpos( $target_param, '..\\' ) !== false ) ) {
        // Immediate termination on any path traversal syntax attempt
        wp_die( 'Security Abort: Request trajectory detected.', '', array( 'response' => 403 ) );
      }
     }

    $current_action = '';
    if (isset($_REQUEST['action'])) {
        $current_action = sanitize_text_field($_REQUEST['action']);
    } elseif (isset($_GET['action'])) {
        $current_action = sanitize_text_field($_GET['action']);
    } elseif (isset($_POST['action'])) {
        $current_action = sanitize_text_field($_POST['action']);
    }

    // SECURITY ARRAYS
    $protected_targets = array(
        // Core Maintenance Loops
        'update-core',
        'do-core-upgrade',

        // Plugin Actions
        'install-plugin',
        'upload-plugin',
        'upgrade-plugin',
        'update-plugin',    // AJAX variant target handle
        'activate-plugin',
        'deactivate-plugin',
        'delete-plugin',

        // Theme Actions
        'install-theme',
        'upload-theme',
        'upgrade-theme',
        'update-theme', // background theme updates
        'switch-theme',
        'delete-theme',

        // Direct Code Modifications
        'edit-theme-plugin',
        'update-file',

        // Core Settings Manipulations
        'update',
        'options',
    );

    // Shield on profile update for common users and admins
     if ( 'update' === $current_action && isset( $GLOBALS['pagenow'] ) )
     {
         $current_page = $GLOBALS['pagenow'];
          if ( 'profile.php' === $current_page || 'user-edit.php' === $current_page )
          {

            $target_user_id = isset( $_REQUEST['user_id'] ) ? absint( $_REQUEST['user_id'] ) : get_current_user_id();
            $target_user_object = get_user_by( 'ID', $target_user_id );
            $current_primary_role = ! empty( $target_user_roles ) ? $target_user_roles[0] : '';

            if ( $target_user_object ) {
                $target_user_roles = (array) $target_user_object->roles;

                // Force the shield ONLY if the profile being updated is an Administrator
                if ( in_array( 'administrator', $target_user_roles, true ) ) {
                    return true;
                }

                if ( isset( $_POST['role'] ) && is_string( $_POST['role'] ) ) {
                     $incoming_new_role = sanitize_key( $_POST['role'] );

                    if ( ! empty( $incoming_new_role ) && $incoming_new_role !== $current_primary_role ) {
                         return true;
                    }
                }

                // Force the post-quantum signature challenge if changing role
                if ( ! empty( $incoming_new_role ) && $incoming_new_role !== $current_primary_role ) {
                    return true;
                }
            }

            if ( ! empty($this->w3mypq_opt_shield['shield_admin_profile_all_users']) OR current_user_can( 'manage_options' ) && ! empty($this->w3mypq_opt_shield['shield_admin_profile']) ) {
              return true;
            }

            return false; // Bypass the shield challenge loop for common (or all) profile updates
          }
     }

    if (in_array($current_action, $protected_targets)) {
        return true;
    }

    // STST SYSTEM LOCKDOWN: Deep AJAX packet intercept checks
    if (defined('DOING_AJAX') && DOING_AJAX) {
        $protected_ajax_actions = array(
            'update-plugin',
            'update-theme',     // Catches background AJAX asset execution routines
            'activate-plugin',
            'edit-theme-plugin',
            'upload-plugin',
            'upload-theme'
        );
        if (in_array($current_action, $protected_ajax_actions)) {
            return true;
        }
    }

    return false;
}


/**
 * Injects our dedicated dashboard AJAX firewall monitor hooks
 * into all administrative workspace footers seamlessly.
 */
public function w3mypq_inject_admin_shield_modal_assets() {

  if ( !is_admin() OR empty($this->w3mypq_opt_shield['shield_active']) ){
    return;
  }

    $challenge_text = isset($this->w3mypq_opt_shield['shield_challenge']) ? $this->w3mypq_opt_shield['shield_challenge'] : '';
    ?>
    <!-- Post-Quantum Modal Core Overlay Layer -->
    <div id="w3_shield_modal_overlay" style="display:none; position:fixed; top:0; left:0; width:100%; height:100%; background:rgba(11,15,25,0.9); z-index:999999; justify-content:center; align-items:center; padding:20px; box-sizing:border-box;">
        <div style="max-width:540px; width:100%; background:#111827; padding:40px; border-radius:12px; border:1px solid #1f2937; box-shadow: 0 20px 25px -5px rgba(0,0,0,0.7); text-align:center; color:#f1f5f9; font-family:-apple-system,BlinkMacSystemFont,sans-serif;">
            <div style="font-size:48px; margin-bottom:20px;">&#128737;&#65039;</div>
            <h2 style="color:#38bdf8; font-size:24px; margin-top:0; font-weight:600;">w3myPQ Shield: Async Lock</h2>
            <p style="color:#9ca3af; font-size:14px; line-height:1.6; margin-bottom:25px;">A background administrative task update has been intercepted. Load your local Server Shield Private ML-DSA Key file to authorize this operation.</p>
            <div id="modal_dropzone" style="border:2px dashed #374151; padding:25px; border-radius:8px; background:#1f2937; cursor:pointer; margin-bottom:20px;">
                <span id="modal_dropzone_text">&#128466;&#65039; Click or Drag to Load Private ML-DSA Key File</span>
                <input type="file" id="modal_file_input" style="display:none;" accept=".key,.txt">
            </div>
            <div id="modal_crypto_status" style="font-size:13px; color:#38bdf8; margin-bottom:15px; display:none; padding:10px; background:#1e293b; border-radius:6px; font-weight:600;"></div>
            <button id="modal_submit_btn" style="background:#0284c7; color:#ffffff; border:none; padding:14px 24px; border-radius:6px; font-weight:600; font-size:14px; cursor:pointer; width:100%; display:none; transition:background 0.2s;">Confirm Identity & Complete Update</button>
            <button onclick="document.getElementById('w3_shield_modal_overlay').style.display='none';" style="background:transparent; color:#9ca3af; border:none; margin-top:15px; font-size:12px; cursor:pointer; text-decoration:underline;">Cancel Operation</button>
        </div>
    </div>

    <script>
    var w3ActiveChallengeSeed = "<?php echo esc_js($challenge_text); ?>";
    var w3CachedWpAjaxTask = null; // THE CACHE: Stores original WordPress AJAX runtime contexts

    (function() {
        // Wait gracefully for the native WordPress lifecycle libraries to load completely
        window.addEventListener('load', function() {
            if (typeof wp !== 'undefined' && wp.updates && wp.updates.ajax) {

                // HOOK NATIVE INSTANCE: Cache the original WordPress library execution handle
                var originalWpUpdatesAjax = wp.updates.ajax;

                wp.updates.ajax = function(action, data) {
                    data = data || {};

                    // If our signature vector is already injected inside the data packet payload, bypass intercept rules
                    if (data.w3mypq_shield_signature) {
                        return originalWpUpdatesAjax.apply(this, arguments);
                    }

                    //console.log('Post-Quantum Shield: intercepted native action:', action);

                    // Cache the original method parameters precisely so we can resume later
                    w3CachedWpAjaxTask = {
                        context: this,
                        args: arguments,
                        dataPayload: data
                    };

                    // Trigger our interactive post-quantum modal overlay display cleanly
                    w3TriggerShieldModal(w3ActiveChallengeSeed);

                    // CONNECTION LOST ERROR: Return a pending jQuery Deferred object.
                    // Pauses the WordPress UI state tracking without throwing connection errors
                    if (typeof jQuery !== 'undefined' && jQuery.Deferred) {
                        return jQuery.Deferred();
                    }
                    return null;
                };
                //console.log('w3myPQ Shield: WordPress Native updates.ajax pipeline wrapped successfully.');
            }
        });
    })();

    function w3TriggerShieldModal(challengeToken) {
        var overlay = document.getElementById('w3_shield_modal_overlay');
        if (overlay) overlay.style.display = 'flex';

        var dropzone = document.getElementById('modal_dropzone');
        var fileInput = document.getElementById('modal_file_input');

        if (dropzone && fileInput) {
            dropzone.onclick = function() { fileInput.click(); };
            fileInput.onchange = function(e) {
                var files = e.target.files;
                if (!files || files.length === 0) return;

                var file = files[0];
                document.getElementById('modal_dropzone_text').innerText = File.name + " (" + file.size + " bytes)";

                var reader = new FileReader();
                reader.onload = function(evt) {
                    w3ProcessModalSigning(evt.target.result.trim());
                };
                reader.readAsText(file);
            };
        }
    }

    function w3ProcessModalSigning(privKey) {
        var statusDiv = document.getElementById('modal_crypto_status');
        var submitBtn = document.getElementById('modal_submit_btn');

        if (statusDiv) {
            statusDiv.style.display = "block";
            statusDiv.style.color = "#38bdf8";
            statusDiv.innerText = "Processing offline ML-DSA cryptographic operations inside background thread...";
        }

        var cleanHexPrivKey = privKey.replace(/-----BEGIN[^-]*-----/gi, '').replace(/-----END[^-]*-----/gi, '').replace(/[^a-f0-9]/gi, '').trim().toLowerCase();
        var coreWorkerUrl = "<?php echo esc_url(plugin_dir_url(__FILE__) . 'js/worker.js'); ?>";
        var nobleLibraryUrl = "<?php echo esc_url(plugin_dir_url(__FILE__) . 'js/noble/noble-mlkem-mldsa-0.7.1.js'); ?>";

        try {
            var wrapperBlobCode = "importScripts('" + coreWorkerUrl + "');";
            var blob = new Blob([wrapperBlobCode], { type: 'application/javascript' });
            var workerBlobUrl = URL.createObjectURL(blob);
            var encryptionWorker = new Worker(workerBlobUrl);

            encryptionWorker.postMessage({
                action: 'SHIELD_SIGN',
                buffer: w3ActiveChallengeSeed,
                privateKey: cleanHexPrivKey,
                library_url: nobleLibraryUrl,
                files: null,
                publicKeys: null,
                senderDsaPrivateKeyHex: '',
                sender_pub_mldsa: '',
                message: ''
            });

            encryptionWorker.onmessage = function(event) {
                var data = event.data;
                if (data && data.type === 'DONE_SHIELD' && data.signature) {
                    if (statusDiv) {
                        statusDiv.style.color = "#10b981";
                        statusDiv.innerText = "Signature calculated successfully.";
                    }
                    if (submitBtn) {
                        submitBtn.style.display = "block";
                        submitBtn.onclick = function() {
                            w3CommitSignedAjaxTask(data.signature);
                        };
                    }
                    encryptionWorker.terminate();
                    URL.revokeObjectURL(workerBlobUrl);
                } else if (data && data.type === 'ERROR') {
                    if (statusDiv) {
                        statusDiv.style.color = "#ef4444";
                        statusDiv.innerText = "Worker Error: " + data.msg;
                    }
                    encryptionWorker.terminate();
                    URL.revokeObjectURL(workerBlobUrl);
                }
            };
        } catch (err) {
            if (statusDiv) statusDiv.innerText = "Allocation Error: " + err.message;
        }
    }

    function w3CommitSignedAjaxTask(computedSignature) {
        var overlay = document.getElementById('w3_shield_modal_overlay');
        if (overlay) overlay.style.display = 'none';

        // THE NATIVE RE-INJECTION FLUSH: Append signature flags straight into the cached native updates data object
        if (w3CachedWpAjaxTask && w3CachedWpAjaxTask.dataPayload) {
            w3CachedWpAjaxTask.dataPayload.w3mypq_shield_signature = computedSignature;
            w3CachedWpAjaxTask.dataPayload.w3mypq_shield_execution_attempt = '1';

            //console.log('Re-firing native WordPress library background transaction authenticated.');

            // Re-fire the cached task utilizing the exact native updater methods context
            if (typeof wp !== 'undefined' && wp.updates && wp.updates.ajax) {
                wp.updates.ajax.apply(w3CachedWpAjaxTask.context, w3CachedWpAjaxTask.args);
            }

            w3CachedWpAjaxTask = null; // Flush cache lines
        } else {
            window.location.reload();
        }
    }
    </script>
    <?php
}

/**
 * Early execution interceptor to trap sensitive operations and demand key verification
 * Queries only the completely isolated w3mypq_server_shield option row.
 */
public function w3mypq_server_shield_interceptor() {

  if ( empty($this->w3mypq_opt_shield['shield_active']) ){
    return;
  }

    $is_test_trigger = (is_admin() && isset($_GET['w3mypq_test_shield']) && $_GET['w3mypq_test_shield'] == '1');

    if ($is_test_trigger || $this->w3mypq_is_action_protected()) {
        if (!$this->w3mypq_verify_shield_private_key()) {

            // If it is an asynchronous background request, always return clean structural JSON
            if (defined('DOING_AJAX') && DOING_AJAX) {
                status_header(403);
                wp_send_json_error(array(
                    'w3mypq_shield_intercept' => 1,
                    'challenge'               => isset($this->w3mypq_opt_shield['shield_challenge']) ? $this->w3mypq_opt_shield['shield_challenge'] : '',
                    'msg'                     => 'Post-Quantum verification required.'
                ));
                exit;
            }

            $this->w3mypq_render_shield_prompt_overlay();
            exit;
        }
    }
}



private function w3mypq_render_shield_prompt_overlay() {

  if ( empty($this->w3mypq_opt_shield['shield_active']) ){
    return;
  }
    status_header(403);

    $has_error = isset($_POST['w3mypq_shield_execution_attempt']);
    $challenge_text = isset($this->w3mypq_opt_shield['shield_challenge']) ? $this->w3mypq_opt_shield['shield_challenge'] : '';
    ?>
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <title>w3myPQ Server Shield Verification</title>
        <style>
            body { font-family: monospace, "Segoe UI", Roboto, sans-serif; background: #0b0f19; color: #f1f5f9; text-align: center; padding: 60px 20px; }
            .fortress-card { max-width: 540px; margin: 0 auto; background: #111827; padding: 40px; border-radius: 12px; border: 1px solid #1f2937; box-shadow: 0 20px 25px -5px rgba(0,0,0,0.7); }
            .icon { font-size: 48px; margin-bottom: 15px; }
            h2 { color: #38bdf8; font-size: 24px; margin-top: 0; font-weight: 600; }
            p { color: #9ca3af; font-size: 14px; line-height: 1.6; margin-bottom: 25px; }
            .key-dropzone { border: 2px dashed #374151; padding: 25px; border-radius: 8px; background: #1f2937; cursor: pointer; margin-bottom: 20px; transition: border-color 0.2s, background 0.2s; }
            .key-dropzone:hover { border-color: #38bdf8; background: #111827; }
            input[type="submit"] { background: #0284c7; color: #ffffff; border: none; padding: 14px 24px; border-radius: 6px; font-weight: 600; font-size: 14px; cursor: pointer; width: 100%; display: none; transition: background 0.2s; margin-top: 20px; }
            input[type="submit"]:hover { background: #0369a1; }
            .error-banner { background: #7f1d1d; border: 1px solid #b91c1c; color: #fca5a5; padding: 12px; border-radius: 6px; margin-bottom: 20px; font-size: 13px; text-align: left; line-height: 1.5; }
            .status-msg { font-size: 13px; color: #38bdf8; margin-bottom: 15px; display: none; font-weight: 600; padding: 10px; background: #1e293b; border-radius: 6px; }
        </style>
    </head>
    <body>
        <div class="fortress-card" id="w3_fortress_card">
            <div class="icon">&#x1F6E1;&#xFE0F;</div>
            <h2>w3myPQ Shield: Active Intercept</h2>
            <p>An administrative system operation or core update signature loop has been intercepted. Load your local Server Shield Private ML-DSA Key file to authorize.</p>

            <?php if ($has_error): ?>
                <div class="error-banner">
                    &#10060; <strong>Cryptographic Signature Rejection:</strong><br>
                    The verified signature vector does not match the active server public anchor. Ensure you are using the correct shared administrative key.
                </div>
            <div style="text-align:center" class=""><a href="<?php echo get_admin_url(); ?>">Cancel operation</a><br><br></div>

            <?php endif; ?>

            <div class="key-dropzone" id="dropzone" onclick="document.getElementById('file_input').click()">
                <span id="dropzone_text">&#128466;&#65039; Click or Drag to Load Private ML-DSA Key File</span>
                <input type="file" id="file_input" style="display:none;" accept=".key,.txt">
            </div>

            <div class="status-msg" id="crypto_status"></div>

            <form method="POST" action="" id="shield_auth_form">
                <?php
                foreach ($_POST as $key => $value) {
                    if ($key === 'w3mypq_shield_signature' || $key === 'w3mypq_shield_execution_attempt') continue;

                    if (is_array($value)) {

                        foreach ($value as $k => $v) {
                            if (is_array($v)) {
                                //Loop into third-level nested blocks
                                foreach ($v as $sub_k => $sub_v) {
                                    echo '<input type="hidden" name="' . esc_attr($key) . '[' . esc_attr($k) . '][' . esc_attr($sub_k) . ']" value="' . esc_attr($sub_v) . '">';
                                }
                            } else {
                                echo '<input type="hidden" name="' . esc_attr($key) . '[' . esc_attr($k) . ']" value="' . esc_attr($v) . '">';
                            }
                        }
                    } else {
                        echo '<input type="hidden" name="' . esc_attr($key) . '" value="' . esc_attr($value) . '">';
                    }
                }

                ?>
                <input type="hidden" name="w3mypq_shield_execution_attempt" value="1">
                <input type="hidden" name="w3mypq_shield_signature" id="w3mypq_shield_signature_input">

            </form>
        </div>
        <script>
        window.onload = function() {
            var fileInput = document.getElementById('file_input');
            if (fileInput) {
                fileInput.addEventListener('change', function(e) {
                    var files = e.target.files;
                    if (!files || files.length === 0) return;

                    var file = files[0];
                    if (document.getElementById('dropzone_text')) {
                        document.getElementById('dropzone_text').innerText = file.name + " (" + file.size + " bytes)";
                    }

                    var reader = new FileReader();
                    reader.onload = function(evt) {
                        var privateKeyData = evt.target.result.trim();
                        executeOnTheFlySigning(privateKeyData);
                    };
                    reader.readAsText(file);
                });
            }
        };

        function executeOnTheFlySigning(privKey) {
           //console.log('Starting cryptographic signature request sequence.');

            if (!document.getElementById('crypto_status')) {
                var newStatus = document.createElement('div');
                newStatus.id = 'crypto_status';
                newStatus.className = 'status-msg';
                var card = document.getElementById('w3_fortress_card');
                if (card) card.insertBefore(newStatus, document.getElementById('shield_auth_form'));
            }

            if (!document.getElementById('submit_btn')) {
                var newBtn = document.createElement('input');
                newBtn.type = 'submit';
                newBtn.id = 'submit_btn';
                newBtn.value = 'Confirm Identity & Commit Task';
                var form = document.getElementById('shield_auth_form');
                if (form) form.appendChild(newBtn);
            }

            document.getElementById('crypto_status').style.display = "block";
            document.getElementById('crypto_status').style.color = "#38bdf8";
            document.getElementById('crypto_status').innerText = "? Processing offline ML-DSA cryptographic operations inside background thread...";

            var cleanHexPrivKey = privKey
                .replace(/-----BEGIN[^-]*-----/gi, '')
                .replace(/-----END[^-]*-----/gi, '')
                .replace(/[^a-f0-9]/gi, '')
                .trim()
                .toLowerCase();

            var serverChallenge = "<?php echo esc_js($challenge_text); ?>";
            var coreWorkerUrl = "<?php echo esc_url(plugin_dir_url(__FILE__) . 'js/worker.js'); ?>";
            var nobleLibraryUrl = "<?php echo esc_url(plugin_dir_url(__FILE__) . 'js/noble/noble-mlkem-mldsa-0.7.1.js'); ?>";

            try {
                // Load worker.js via a wrapper Blob
                var wrapperBlobCode = "importScripts('" + coreWorkerUrl + "');";
                var blob = new Blob([wrapperBlobCode], { type: 'application/javascript' });
                var workerBlobUrl = URL.createObjectURL(blob);

                //console.log('Spawning isolated proxy worker loop...');
                var encryptionWorker = new Worker(workerBlobUrl);

                encryptionWorker.postMessage({
                    action: 'SHIELD_SIGN',
                    buffer: serverChallenge,
                    privateKey: cleanHexPrivKey,
                    library_url: nobleLibraryUrl,
                    files: null,
                    publicKeys: null,
                    senderDsaPrivateKeyHex: '',
                    sender_pub_mldsa: '',
                    message: ''
                });

                encryptionWorker.onmessage = function(event) {
                    var data = event.data;

                    if (data && data.type === 'LOG') {
                        console.log('Message from Worker:', data.msg);
                        if (document.getElementById('crypto_status')) {
                            document.getElementById('crypto_status').innerText = "? " + data.msg;
                        }
                    }

                    if (data && data.type === 'DONE_SHIELD' && data.signature) {
                        if (document.getElementById('w3mypq_shield_signature_input')) {
                            document.getElementById('w3mypq_shield_signature_input').value = data.signature;
                        }

                        if (document.getElementById('crypto_status')) {
                            document.getElementById('crypto_status').style.color = "#10b981";
                            document.getElementById('crypto_status').innerText = "Signature calculated successfully.";
                        }
                        if (document.getElementById('submit_btn')) {
                            document.getElementById('submit_btn').style.display = "block";
                        }
                        encryptionWorker.terminate();
                        URL.revokeObjectURL(workerBlobUrl);

                    } else if (data && data.type === 'ERROR') {
                        if (document.getElementById('crypto_status')) {
                            document.getElementById('crypto_status').style.color = "#ef4444";
                            document.getElementById('crypto_status').innerText = "Worker Error: " + data.msg;
                        }
                        encryptionWorker.terminate();
                        URL.revokeObjectURL(workerBlobUrl);
                    }
                };

                encryptionWorker.onerror = function(err) {
                    console.error("Worker Thread Fatal Compile Exception:", err);
                    if (document.getElementById('crypto_status')) {
                        document.getElementById('crypto_status').style.color = "#ef4444";
                        document.getElementById('crypto_status').innerText = "Worker Compile Error on line " + err.lineno + ": " + err.message;
                    }
                    encryptionWorker.terminate();
                    URL.revokeObjectURL(workerBlobUrl);
                };

            } catch (err) {
                if (document.getElementById('crypto_status')) {
                    document.getElementById('crypto_status').style.color = "#ef4444";
                    document.getElementById('crypto_status').innerText = "Worker Allocation Failed: " + err.message;
                }
            }
        }
        </script>
    </body>
    </html>
    <?php
}

/* This run both front and back end */
public function w3mypq_global_firewall_shield() {

   if ( empty($this->w3mypq_opt_shield['shield_active']) ){
        return;
   }

    // Inspect the core parameters exploits
    $vulnerable_inputs = array( 'pagename', 'page', 'rest_route' );

    foreach ( $vulnerable_inputs as $param ) {
        if ( isset( $_REQUEST[$param] ) && is_string( $_REQUEST[$param] ) ) {
            $value_to_check = urldecode( $_REQUEST[$param] );

            // Intercept directory traversals
            if (
                strpos( $value_to_check, '../' ) !== false ||
                strpos( $value_to_check, '..\\' ) !== false ||
                strpos( $value_to_check, 'wp-config' ) !== false
            ) {
                // Terminate request before core routing or locate_template() runs
                wp_die(
                    __( 'Cryptographic Abort: Malicious request directory traversal trajectory block.', 'w3mypq' ),
                    __( 'Server Shield Triggered', 'w3mypq' ),
                    array( 'response' => 403 )
                );
            }
        }
    }
}

/*************

 ----------- Server shield - ONLY - code END

*************/


} // END class W3MYPQ_Handler

# INIT w3myPQ

$w3mypq_handler = new W3MYPQ_Handler();

register_activation_hook( __FILE__, 'w3mypq_plugin_activation' );

function w3mypq_plugin_activation() {
    if ( ! wp_next_scheduled( 'w3mypq_cleanup_hook' ) ) {
        wp_schedule_event( time(), 'daily', 'w3mypq_cleanup_hook' );
    }
}

register_deactivation_hook( __FILE__, 'w3mypq_plugin_deactivation' );

function w3mypq_plugin_deactivation() {
    wp_clear_scheduled_hook( 'w3mypq_cleanup_hook' );
}


/**
 * RECONSTRUCTED ZERO-KNOWLEDGE PORTABLE PQ LOADER
 * Automatically registers and loads the ParagonIE post-quantum library files out from our custom subfolder directory.
 */

spl_autoload_register(function ($class) {
    // Target the library's exact structural namespace parameters
    $prefix = 'ParagonIE\\PQCrypto';
    $base_dir = W3MYPQ_PLUGIN_DIR . 'php/pqcrypto_compat/src/';

    // Does the class use the post-quantum library namespace prefix?
    $len = strlen($prefix);
    if (strncmp($prefix, $class, $len) !== 0) {
        return; // Pass it onto other system class registers
    }

    // Map the relative namespace paths directly down to the source text file names
    $relative_class = substr($class, $len);
    $file = $base_dir . str_replace('\\', '/', $relative_class) . '.php';

    // If the file exists on the local drive configuration, require it instantly
    if (file_exists($file)) {
        require_once $file;
    }
});


 /**
 * GLOBAL ZERO-KNOWLEDGE CORS OVERRIDE FOR BPQ TRANSFERS
 * Guarantees cross-origin delivery safely from the local file system without disrupting body buffers.
 */
 // May not required
/*
add_action('init', function() {
    // Sniff if the incoming request is targeting our custom post-quantum API namespace
    if (isset($_SERVER['REQUEST_URI']) && strpos($_SERVER['REQUEST_URI'], '/wp-json/w3mypq/v1/') !== false) {

        // Allow scripts loaded from the filesystem (which send a 'null' or unassigned origin)
        header('Access-Control-Allow-Origin: *');
        header('Access-Control-Allow-Methods: POST, GET, OPTIONS');
        header('Access-Control-Allow-Headers: Authorization, Content-Type, X-WP-Nonce, X-Requested-With');
        header('Access-Control-Allow-Credentials: false');

        // ONLY call exit; if the browser sent a silent pre-flight OPTIONS check request
        // If it is a real POST request carrying data, let it stream through down to the callback handlers
        if (isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
            status_header(200);
            exit;
        }
    }
}, 1); // Priority 1 ensures this executes at the absolute beginning of the WordPress load cycle
*/

