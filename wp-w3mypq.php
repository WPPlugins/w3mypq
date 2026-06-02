<?php
/**
 * Plugin Name: w3mypq
 * Plugin URI: http://www.axew3.com/w3
 * Description: encryption, privacy, post-quantum, ml-kem, secure-file-sharing.
 * Version: 1.0.0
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

if ( !function_exists( 'add_action' ) ) {

  die( 'Hi there.' );

}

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

    // Properties to replace global defines
    private $plugin_dir;
    private $version = '1.0';

    public function __construct() {

        // Register the hooks
        add_action( 'rest_api_init', array( $this, 'w3mypq_register_key_endpoint' ) );
        add_shortcode( 'w3mypq_short', array( $this, 'w3mypq_getBody_short' ) );

        add_action( 'show_user_profile', array( $this, 'w3mypq_display_profile_key_field' ) );
        add_action( 'edit_user_profile', array( $this, 'w3mypq_display_profile_key_field' ) );
        add_action( 'personal_options_update', array( $this, 'w3mypq_save_profile_key_field' ) );
        add_action( 'edit_user_profile_update', array( $this, 'w3mypq_save_profile_key_field' ) );

        add_action( 'wp_enqueue_scripts', array( $this, 'w3mypq_load_scripts' ) );
        add_action( 'wp_enqueue_scripts', array( $this, 'w3mypq_enqueue_style' ) );

        if ( ! wp_next_scheduled( 'w3mypq_cleanup_hook' ) ) {
            wp_schedule_event( time(), 'daily', 'w3mypq_cleanup_hook' );
        }
        add_action( 'w3mypq_cleanup_hook', array( $this, 'w3mypq_purge_old_files' ) );

        add_filter( 'upload_mimes', array( $this, 'w3mypq_allow_custom_uploads' ) );

    }

   function w3mypq_allow_custom_uploads( $mimes ) {
    // Add custom extension so mapped to its binary MIME type
    $mimes['w3mypq'] = 'application/octet-stream';
    return $mimes;
   }

    public function w3mypq_load_scripts() {

        if ( $this->should_load() ) {

            // Enqueue the Noble PQC Compiled library
            wp_enqueue_script(
                'noble-pq-final',
                W3MYPQ_PLUGIN_URL . 'js/noble/noble-mlkem-mldsa-0.6.1.js',
                array(),
                '0.6.1',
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

            if ( isset($_GET['w3download']) && isset($_GET['key']) ) {
                if ( isset($_GET['sid']) ) {
                    $sender_pub_mldsa = get_user_meta( intval($_GET['sid']), 'w3mypq_public_mldsa', true );
                    $sender_pub_mldsa = empty($sender_pub_mldsa) ? 0 : $sender_pub_mldsa;
                }
            }

            $max_upload  = wp_convert_hr_to_bytes( ini_get( 'upload_max_filesize' ) );
            $max_post    = wp_convert_hr_to_bytes( ini_get( 'post_max_size' ) );
            $limit       = min( $max_upload, $max_post );
            $limit_human = size_format($limit);

            $current_user     = wp_get_current_user();
            $public_key_mlkem = get_user_meta( $current_user->ID, 'w3mypq_public_mlkem', true );
            $public_key_mldsa = get_user_meta( $current_user->ID, 'w3mypq_public_mldsa', true );

            // Safely package and localize the config object directly onto our core script
            // WordPress will automatically handle escaping, json encoding, and variable translation safely.
            wp_localize_script( 'w3mypq-core', 'w3mypqConfig', array(
                'root'                => esc_url_raw( rest_url('w3mypq/v1/') ),
                'nonce'               => wp_create_nonce( 'wp_rest' ),
                'current_user_id'     => (int)$current_user->ID,
                'current_user_login'  => $current_user->user_login,
                'current_user_email'  => $current_user->user_email,
                'public_key_mlkem'    => $public_key_mlkem,
                'public_key_mldsa'    => $public_key_mldsa,
                'library_url'         => W3MYPQ_PLUGIN_URL . 'js/noble/noble-mlkem-mldsa-0.6.1.js',
                'worker_url'          => W3MYPQ_PLUGIN_URL . 'js/worker.js',
                'max_upload_size'     => (int)$limit,
                'max_upload_human'    => $limit_human,
                'sender_pub_mldsa'    => $sender_pub_mldsa,
                'w3mypqPermalink'     => esc_url_raw( get_permalink( $page_id ) ),
            ));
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
        'w3mypq-style', // Unique handle name for your stylesheet
        $h,
        array(),
        '1.0.0',
        'screen' // Media type ('all', 'screen' or 'print')
    );
  }
}


  public function w3mypq_purge_old_files() {
    $upload_dir = wp_upload_dir();
    $path = $upload_dir['basedir'] . '/w3mypq_vault/';

    if ( is_dir($path) ) {
        foreach ( glob("$path/*.txt") as $file ) {
            // If file is older than 24 hours (86400 seconds)
            // If file is older than 48 hours (172800 seconds)
            if ( time() - filemtime($file) > 172800 ) {
                wp_delete_file($file);
                delete_option('w3mypq_token_'. basename($file));
            }
        }
    }
  }

    /**
     * Shortcode to return the body content
     */
public function w3mypq_getBody_short() {

  if ( $this->should_load() ) {

    $custom_plugin_dir = WP_PLUGIN_DIR . '/w3mypq-custom/w3mypq_body.html';
    $default_file = W3MYPQ_PLUGIN_DIR . 'w3mypq_body.html';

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
        'w3_mypgpPermalink' => array(
            'type'              => 'string',
            'sanitize_callback' => 'esc_url_raw',
            'required'          => false,
        ),
    ),

    'permission_callback' => function( $request ) {
        if ( ! is_user_logged_in() ) {
         return new WP_Error( 'rest_forbidden', __( 'You must be logged in to upload payloads.', 'w3mypq' ), array( 'status' => 401 ) );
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

}


public function get_encrypted_content( $request ) {
    $filename    = sanitize_file_name( $request->get_param( 'file' ) );
    $token       = sanitize_text_field( $request->get_param( 'key' ) );
    $saved_token = get_option( 'w3mypq_token' . $filename );

    $file_base_name = pathinfo( $filename, PATHINFO_FILENAME );

    // Look up using the base name, appended with the raw extension of our upload script explicitly saves
    $saved_token = get_option( 'w3mypq_token_' . $file_base_name . '.txt' );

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
    $unames        = $request->get_param( 'unames' );
    $raw_download  = $request->get_param( 'downloadLink' );

    $current_user  = wp_get_current_user();
    $sender_name   = $current_user->display_name;

    if ( empty( $unames ) ) {
     return new WP_Error( 'no_users', __( 'No users were provided, and no emails were sent.', 'w3mypq' ), array( 'status' => 400 ) );
    }

    // CONTEXT-SPECIFIC SANITIZATION & DECODING
    // First, sanitize the string parameter as a raw server-executable URL path
    $sanitized_url = esc_url_raw( $raw_download );
    // Second, convert HTML entities like &amp; back into raw literal symbols (&) for plain text email transport
    $downloadLink  = wp_specialchars_decode( $sanitized_url );

    // Compile the Plain Text Message context
    $subject = sprintf( __( 'New Encrypted Message from %s', 'w3mypq' ), $sender_name );
    $message = sprintf(
        __( "Hello,\n\n%1\$s has sent you an encrypted file.\n\nYou can download it here:\n%2\$s\n\nNote: Decrypting this file requires your associated Private ML-KEM key.", 'w3mypq' ),
        $sender_name,
        $downloadLink
    );

    // Turn parameters array into a clean matrix of safe integer IDs
    # TODO: This var name need to be fixed/changed all over: note that unames are int ids!
    $ids = is_array( $unames ) ? array_map( 'absint', $unames ) : array( absint( $unames ) );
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
                    <?php esc_html_e("You may replace it with your own ML-KEM-1024 public key generated elsewhere.", "w3mypq"); ?>
                </span>
            </td>
        </tr>

         <tr>
            <th><label for="w3mypq_public_mldsa">
                <?php esc_html_e("Public ML-DSA", "w3mypq"); ?>
                <br>
                <?php esc_html_e("(Sign) Key", "w3mypq"); ?>
                </label></th>
            <td>
                <textarea name="w3mypq_public_mldsa" id="w3mypq_public_mldsa" rows="5" cols="30" class="regular-text" style="font-family:monospace;"><?php echo esc_textarea( get_user_meta( $user->ID, 'w3mypq_public_mldsa', true ) ); ?></textarea>
                <br />
                <span class="description">
                  <?php esc_html_e("This is your ML-DSA public key, used by recipients to verify the digital signature and ensure the authenticity and integrity of the file.", "w3mypq"); ?>
                    <br>
                    <?php esc_html_e("You may replace it with your own ML-DSA-87 public key generated elsewhere.", "w3mypq"); ?>
                </span>
            </td>
        </tr>
    </table>
    <?php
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

    if ( isset( $_POST['w3mypq_public_mlkem'] ) ) {
        // Use sanitize_textarea_field to preserve the KEY block formatting
        update_user_meta( $user_id, 'w3mypq_public_mlkem', sanitize_textarea_field( wp_unslash($_POST['w3mypq_public_mlkem']) ) );
    }
    if ( isset( $_POST['w3mypq_public_mldsa'] ) ) {
        // Use sanitize_textarea_field to preserve the KEY block formatting
        update_user_meta( $user_id, 'w3mypq_public_mldsa', sanitize_textarea_field( wp_unslash($_POST['w3mypq_public_mldsa']) ) );
    }
}


public function handle_encrypted_upload( $request ) {
    $params = $request->get_body_params();
    $files  = $request->get_file_params();

    // Basic validation
    if ( empty( $files['w3_encrypted_payload'] ) ) {
     return new WP_Error( 'no_file', __( 'No file uploaded.', 'w3mypq' ), array( 'status' => 400 ) );
    }

    $raw_file = $files['w3_encrypted_payload'];

    $file_ext = strtolower( pathinfo( $raw_file['name'], PATHINFO_EXTENSION ) );
    if ( $file_ext !== 'w3mypq' ) { // Removed the leading dot
     return new WP_Error( 'invalid_type', __( 'Security error: Only .w3mypq files are permitted.', 'w3mypq' ), array( 'status' => 403 ) );
    }

    // WordPress file handling
    if ( ! function_exists( 'wp_handle_upload' ) ) {
        require_once ABSPATH . 'wp-admin/includes/file.php';
    }

    // 'test_type' => true forces WordPress to verify the mime-type matches the extension
    $upload_overrides = array( 'test_form' => false, 'test_type' => true );
    $move_file = wp_handle_upload( $raw_file, $upload_overrides );

    if ( isset( $move_file['error'] ) ) {
        return new WP_Error( 'upload_error', $move_file['error'], array( 'status' => 500 ) );
    }

    //  Prepare Secure Vault
    $upload_dir = wp_upload_dir();
    $vault_path = $upload_dir['basedir'] . '/w3mypq_vault';

    if ( ! file_exists( $vault_path ) ) {
        wp_mkdir_p( $vault_path );
        // Ensure the directory is inaccessible from the web
        file_put_contents( $vault_path . '/.htaccess', "Deny from all" );
    }

    // Move to Vault
    if ( ! WP_Filesystem() ) {
        return new WP_Error( 'fs_error', 'Filesystem error.', array( 'status' => 500 ) );
    }
    global $wp_filesystem;

    $filename    = 'msg_' . time() . '_' . wp_generate_password( 8, false ) . '.txt';
    $destination = $vault_path . '/' . $filename;

    if ( $wp_filesystem->move( $move_file['file'], $destination, true ) ) {

        // Use third parameter 'false' to prevent autoloading this option
        update_option( 'w3mypq_token_' . $filename, wp_generate_password( 32, false ), false );

        $permalink = isset( $params['w3_mypgpPermalink'] ) ? esc_url_raw( $params['w3_mypgpPermalink'] ) : home_url();
        $uid       = get_current_user_id();

        $raw_link      = $permalink . "?w3download=$filename&key=" . get_option( 'w3mypq_token_' . $filename ) . "&sid=$uid";
        $download_link = wp_nonce_url( $raw_link, 'w3_download_action' );

        return rest_ensure_response( array(
            'success'       => true,
            'message'       => 'Encrypted file received and saved inside secure vault!',
            'download_link' => esc_url_raw( $download_link ),
        ) );
    }

     return new WP_Error( 'save_fail', __( 'Could not save file inside secure vault folder.', 'w3mypq' ), array( 'status' => 500 ) );
}



public function get_wp_users( $request ) {

    // FIX: Context-specific sanitization for structural search strings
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

    // FIX: Add translation formatting capability to response blocks
    if ( ! is_array( $uidsAry ) ) {
        return new WP_Error( 'invalid_data', __( 'UIDs must be an array', 'w3mypq' ), array( 'status' => 400 ) );
    }

    # Force MAX 5 recipients // Offer option
    if ( count( $uidsAry ) > 5 ) {
        $uidsAry = array_slice( $uidsAry, 0, 5 );
    }

    // FIX: Use absint instead of intval to validate positive database identifiers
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

}

new W3MYPQ_Handler();