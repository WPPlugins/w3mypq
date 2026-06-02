<?php

defined( 'WP_UNINSTALL_PLUGIN' ) or die( 'forbidden' );

   global $wpdb;

     $u = $wpdb->prefix . 'usermeta';
     $o = $wpdb->prefix . 'options';
     $wpdb->query("DELETE FROM $u WHERE meta_key = 'w3mypq_public_mlkem'");
     $wpdb->query("DELETE FROM $u WHERE meta_key = 'w3mypq_public_mldsa'");
     $wpdb->query("DELETE FROM $o WHERE option_name REGEXP 'w3mypq_token_msg'");