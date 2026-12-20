pub mod alerts;
pub mod connection_monitor;
pub mod dashboard;
pub mod db;
pub mod file_security;
pub mod logs;
pub mod network;
pub mod onboarding;
pub mod privileged_client;
pub mod services;
pub mod types;
pub mod users;
pub mod vpn;

use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            let handle = app.handle().clone();

            let conn = db::init_db(&handle)
                .expect("failed to open database");
            handle.manage(db::DbState(std::sync::Mutex::new(conn)));

            network::start_network_usage_collector(handle.clone());
            connection_monitor::start_connection_monitor(handle.clone());

            let splash = app.get_webview_window("splash");
            let main = app.get_webview_window("main").clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(1800));
                if let Some(s) = splash {
                    let _ = s.close();
                }
                if let Some(m) = &main {
                    let _ = m.show();
                    let _ = m.set_focus();
                }
            });

            // System tray
            use tauri::menu::{MenuBuilder, MenuItemBuilder};
            use tauri::tray::TrayIconBuilder;

            let show_item = MenuItemBuilder::with_id("show", "Show Window").build(app)?;
            let hide_item = MenuItemBuilder::with_id("hide", "Hide Window").build(app)?;
            let quit_item = MenuItemBuilder::with_id("quit", "Quit").build(app)?;

            let menu = MenuBuilder::new(app)
                .item(&show_item)
                .item(&hide_item)
                .separator()
                .item(&quit_item)
                .build()?;

            TrayIconBuilder::new()
                .icon(app.default_window_icon().unwrap().clone())
                .menu(&menu)
                .tooltip("Linux Security Hub")
                .on_menu_event(|app, event| {
                    match event.id().as_ref() {
                        "show" => {
                            if let Some(window) = app.get_webview_window("main") {
                                let _ = window.show();
                                let _ = window.set_focus();
                            }
                        }
                        "hide" => {
                            if let Some(window) = app.get_webview_window("main") {
                                let _ = window.hide();
                            }
                        }
                        "quit" => app.exit(0),
                        _ => {}
                    }
                })
                .on_tray_icon_event(|tray, event| {
                    if let tauri::tray::TrayIconEvent::Click { .. } = event {
                        if let Some(window) = tray.app_handle().get_webview_window("main") {
                            if window.is_visible().unwrap_or(false) {
                                let _ = window.hide();
                            } else {
                                let _ = window.show();
                                let _ = window.set_focus();
                            }
                        }
                    }
                })
                .build(app)?;

            // Close to tray instead of quitting
            if let Some(window) = app.get_webview_window("main") {
                let w = window.clone();
                window.on_window_event(move |event| {
                    if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                        api.prevent_close();
                        let _ = w.hide();
                    }
                });
            }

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
            network::set_dns_entries_enabled,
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
            // Backend readiness
            privileged_client::get_backend_readiness,
            // Onboarding
            onboarding::check_dependencies,
            onboarding::get_dependency_install_guidance,
            // Logs
            logs::get_logs,
            logs::export_logs,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
