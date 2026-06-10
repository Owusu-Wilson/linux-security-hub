pub mod alerts;
pub mod dashboard;
pub mod db;
pub mod file_security;
pub mod logs;
pub mod network;
pub mod services;
pub mod types;
pub mod users;
pub mod vpn;

use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            // Initialise the database on startup so tables exist before any
            // command tries to use them.
            let conn = db::init_db(app.handle())
                .expect("failed to open database");
            app.manage(db::DbState(std::sync::Mutex::new(conn)));
            // Start the background network-usage collector.
            network::start_network_usage_collector(app.handle().clone());

            // Transition splash → main after a brief delay so the splash is visible.
            let splash = app.get_webview_window("splash").clone();
            let main = app.get_webview_window("main").clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(1800));
                if let Some(s) = splash {
                    let _ = s.close();
                }
                if let Some(m) = main {
                    let _ = m.show();
                    let _ = m.set_focus();
                }
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            // Dashboard
            dashboard::get_dashboard_status,
            dashboard::get_system_info,
            // Network
            network::get_network_devices,
            network::get_active_connections,
            network::get_open_ports,
            network::toggle_firewall,
            network::get_dns_block_list,
            network::get_dns_block_stats,
            network::check_dns_privileges,
            network::setup_dns_privileges,
            network::add_dns_block_entry,
            network::remove_dns_block_entry,
            network::set_dns_entry_enabled,
            network::toggle_dns_category,
            network::import_dns_blocklist,
            network::get_network_info,
            network::get_network_usage,
            network::get_live_network_usage,
            network::reset_network_usage,
            network::nmap_scan_services,
            network::nmap_scan_ports,
            // File security
            file_security::start_file_scan,
            file_security::get_quarantine_list,
            file_security::quarantine_file,
            file_security::restore_quarantine,
            file_security::delete_quarantine,
            file_security::set_integrity_baseline,
            file_security::run_integrity_check,
            // Users & permissions
            users::get_system_users,
            users::run_permission_audit,
            // Services & processes
            services::get_services,
            services::set_service_startup,
            services::get_processes,
            // VPN — NetworkManager
            vpn::get_vpn_profiles,
            vpn::connect_vpn,
            vpn::disconnect_vpn,
            vpn::set_kill_switch,
            vpn::set_vpn_autoconnect,
            // VPN — WireGuard native
            vpn::generate_wireguard_keys,
            vpn::write_wireguard_config,
            vpn::wireguard_up,
            vpn::wireguard_down,
            vpn::get_wireguard_telemetry,
            // Alerts
            alerts::get_alerts,
            alerts::acknowledge_alert,
            // Logs
            logs::get_logs,
            logs::export_logs,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
