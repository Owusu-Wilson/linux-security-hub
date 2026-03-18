// Learn more about Tauri commands at https://tauri.app/develop/calling-rust/
pub mod dashboard;
pub mod db;
pub mod network;
pub mod types;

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
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
