// Learn more about Tauri commands at https://tauri.app/develop/calling-rust/
pub mod dashboard;
pub mod db;
pub mod file_security;
pub mod network;
pub mod services;
pub mod types;
pub mod users;

#[tauri::command]
fn greet(name: &str) -> String {
    format!("Hello, {}! You've been greeted from Rust!", name)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            greet,
            dashboard::get_dashboard_status,
            network::get_network_devices,
            network::get_active_connections,
            network::get_open_ports,
            network::toggle_firewall,
            network::get_dns_block_list,
            network::add_dns_block_entry,
            network::remove_dns_block_entry,
            network::get_network_info,
            file_security::start_file_scan,
            file_security::get_quarantine_list,
            file_security::quarantine_file,
            file_security::restore_quarantine,
            file_security::delete_quarantine,
            file_security::set_integrity_baseline,
            file_security::run_integrity_check,
            users::get_system_users,
            users::run_permission_audit,
            services::get_services,
            services::set_service_startup,
            services::get_processes,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
