<?php
/**
 * Plugin Name: My Plugin (fixture)
 */

add_action( 'wp_ajax_nopriv_mp_lookup', 'mp_lookup' );
add_action( 'wp_ajax_mp_save', 'mp_save' );
add_action( 'rest_api_init', function () {
	register_rest_route( 'mp/v1', '/items/(?P<id>\d+)', array(
		'methods'             => 'GET',
		'callback'            => 'mp_rest_item',
		'permission_callback' => '__return_true',
	) );
} );

function mp_lookup() {
	global $wpdb;
	$q = $_POST['q'];
	$rows = $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}mp WHERE name = '$q'" );
	wp_send_json( $rows );
}

function mp_save() {
	check_ajax_referer( 'mp_save' );
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die();
	}
	update_option( 'mp_setting', sanitize_text_field( $_POST['v'] ) );
}

function mp_rest_item( $request ) {
	global $wpdb;
	return $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}mp WHERE id = %d", $request['id'] ) );
}
