<?php

defined( 'WP_UNINSTALL_PLUGIN' ) or die('forbidden');

   global $wpdb;

  // DB cleanup usermeta and transients

     $u = $wpdb->prefix . 'usermeta';
     $o = $wpdb->prefix . 'options';
     $wpdb->query("DELETE FROM $u WHERE meta_key = 'w3mypq_public_mlkem'");
     $wpdb->query("DELETE FROM $u WHERE meta_key = 'w3mypq_public_mldsa'");
     $wpdb->query("DELETE FROM $o WHERE option_name REGEXP 'w3mypq_token_msg' OR option_name REGEXP '_transient_w3mypq_' OR option_name REGEXP '_transient_timeout_w3mypq_'" );
     $wpdb->query("DELETE FROM $o WHERE option_name = 'w3mypq_server_shield'" );

  // Erase the custom plugin folders from the uploads directory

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