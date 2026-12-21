Author of the program: Klara Sauanova (Satbayev University).
Copyright holder: Satbayev University.
The program is registered in the State Register of Rights to Copyright Objects of the Republic of Kazakhstan,
certificate No. 79678 of 13 October 2026.
The full SigmaHQ rule set is not redistributed here. The files listed below contain excerpts of individual rules; those rules remain under the Detection Rule License 1.1, and their authors are named in the table.

# Third-party content: SigmaHQ rules

Some files of this repository quote or derive from detection rules of the SigmaHQ project
(https://github.com/SigmaHQ/sigma, commit da9bb07d642a2826e89702445d32c795209ec108). The rules are
released under the Detection Rule License (DRL) 1.1:
https://github.com/SigmaHQ/Detection-Rule-License. That licence, and not the MIT or CC BY 4.0
licence of this repository, applies to the content below. The rules are not endorsed or changed
here; where a file holds a modified form, the table says so.

| File | What it holds | Form |
|---|---|---|
| `core/manual_check_30.txt` | the condition and the detection section of 30 rules | excerpts; long value lists shortened |
| `revision/implic.json` | pairs of detection values of 221 rules | extracted |
| `revision/backend21/data/compare.json` | the queries of 9 rules, cut at 1500 characters | translated by pySigma |
| `revision/semantics/not_translation.md`, `not_translation_pysigma-1.5.0.json`, `not_translation_pysigma-2.0.3.json` | the queries of two rules | translated by pySigma |
| `paper1/null_semantics/results/*/semantics_check.json` | the queries of 26 rules | translated by pySigma |

Other tables name rules by path, title or identifier and hold no rule text. The SigmaHQ
regression events are read from the corpus checkout and are not included. The 14 rules in
`revision/semantics/cases/` and the rules inside `core/test_*.py` were written by the authors of
this repository.

The 282 rules quoted in these files, by path at the commit above, with the content of their `author` field:

| Rule | Author |
|---|---|
| `rules-emerging-threats/2017/Malware/Hancitor/proc_access_win_malware_verclsid_shellcode.yml` | John Lambert (tech), Florian Roth (Nextron Systems) |
| `rules-emerging-threats/2018/Malware/Elise-Backdoor/proc_creation_win_malware_elise.yml` | Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) |
| `rules-emerging-threats/2018/TA/APT32-Oceanlotus/registry_event_apt_oceanlotus_registry.yml` | megan201296, Jonhnathan Ribeiro |
| `rules-emerging-threats/2018/TA/OilRig/proc_creation_win_apt_oilrig_mar18.yml` | Florian Roth (Nextron Systems), Markus Neis, Jonhnathan Ribeiro, Daniil Yugoslavskiy, oscd.community |
| `rules-emerging-threats/2019/Exploits/CVE-2019-1378/proc_creation_win_exploit_cve_2019_1378.yml` | Florian Roth (Nextron Systems), oscd.community, Jonhnathan Ribeiro |
| `rules-emerging-threats/2019/Malware/Formbook/proc_creation_win_malware_formbook.yml` | Florian Roth (Nextron Systems), oscd.community, Jonhnathan Ribeiro |
| `rules-emerging-threats/2019/TA/APT31/proc_creation_win_apt_apt31_judgement_panda.yml` | Florian Roth (Nextron Systems) |
| `rules-emerging-threats/2019/TA/MustangPanda/proc_creation_win_apt_mustangpanda.yml` | Florian Roth (Nextron Systems), oscd.community |
| `rules-emerging-threats/2020/TA/Lazarus/proc_creation_win_apt_lazarus_group_activity.yml` | Florian Roth (Nextron Systems), wagga |
| `rules-emerging-threats/2020/TA/SolarWinds-Supply-Chain/proc_creation_win_apt_unc2452_ps.yml` | Florian Roth (Nextron Systems) |
| `rules-emerging-threats/2020/TA/Winnti/proc_creation_win_apt_winnti_mal_hk_jan20.yml` | Florian Roth (Nextron Systems), Markus Neis |
| `rules-emerging-threats/2021/Exploits/CVE-2021-1675/registry_event_cve_2021_1675_mimikatz_printernightmare_drivers.yml` | Markus Neis, @markus_neis, Florian Roth |
| `rules-emerging-threats/2021/Exploits/CVE-2021-43798/web_cve_2021_43798_grafana.yml` | Florian Roth (Nextron Systems) |
| `rules-emerging-threats/2021/Exploits/CVE-2021-44228/web_cve_2021_44228_log4j_fields.yml` | Florian Roth (Nextron Systems) |
| `rules-emerging-threats/2021/Exploits/ProxyShell-Exploit/web_exchange_proxyshell.yml` | Florian Roth (Nextron Systems), Rich Warren |
| `rules-emerging-threats/2021/Malware/Small-Sieve/file_event_win_malware_small_sieve_evasion_typo.yml` | Nasreddine Bencherchali (Nextron Systems), X__Junior (Nextron Systems) |
| `rules-emerging-threats/2021/TA/HAFNIUM/proc_creation_win_apt_hafnium.yml` | Florian Roth (Nextron Systems) |
| `rules-emerging-threats/2021/TA/HAFNIUM/web_exchange_exploitation_hafnium.yml` | Florian Roth (Nextron Systems) |
| `rules-emerging-threats/2021/TA/Kaseya-Supply-Chain/proc_creation_win_apt_revil_kaseya.yml` | Florian Roth (Nextron Systems) |
| `rules-emerging-threats/2021/TA/SOURGUM/proc_creation_win_apt_sourgrum.yml` | MSTIC, FPT.EagleEye |
| `rules-emerging-threats/2021/TA/UNC2546/web_unc2546_dewmode_php_webshell.yml` | Florian Roth (Nextron Systems) |
| `rules-emerging-threats/2022/Exploits/CVE-2022-44877/web_cve_2022_44877_exploitation_attempt.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules-emerging-threats/2023/Exploits/CVE-2023-34362-MOVEit-Transfer-Exploit/file_event_win_exploit_cve_2023_34362_moveit_transfer.yml` | Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) |
| `rules-emerging-threats/2023/Malware/COLDSTEEL/proc_creation_win_malware_coldsteel_cleanup.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules-emerging-threats/2023/Malware/DarkGate/proc_creation_win_malware_darkgate_autoit3_from_susp_parent_and_location.yml` | Micah Babinski |
| `rules-emerging-threats/2023/TA/Mint-Sandstorm/proc_creation_win_apt_mint_sandstorm_aspera_faspex_susp_child_process.yml` | Nasreddine Bencherchali (Nextron Systems), MSTIC (idea) |
| `rules-emerging-threats/2023/TA/Mint-Sandstorm/proc_creation_win_apt_mint_sandstorm_manage_engine_susp_child_process.yml` | Nasreddine Bencherchali (Nextron Systems), MSTIC (idea) |
| `rules-emerging-threats/2023/TA/Mustang-Panda-Australia-Campaign/proc_creation_win_apt_mustang_panda_indicators.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules-emerging-threats/2023/TA/PaperCut-Print-Management-Exploitation/proc_creation_win_papercut_print_management_exploitation_indicators.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules-emerging-threats/2023/TA/UNC4841-Barracuda-ESG-Zero-Day-Exploitation/file_event_lnx_apt_unc4841_file_indicators.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules-emerging-threats/2024/Exploits/CVE-2024-37085/proc_creation_win_exploit_cve_2024_37085_esxi_admins_group_creation.yml` | frack113 |
| `rules-emerging-threats/2024/Malware/kapeka/proc_creation_win_malware_kapeka_backdoor_rundll32_execution.yml` | Swachchhanda Shrawan Poudel, Nasreddine Bencherchali (Nextron Systems) |
| `rules-emerging-threats/2024/TA/Forest-Blizzard/file_event_win_apt_forest_blizzard_activity.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules-emerging-threats/2025/Exploits/CVE-2025-31324/web_lnx_exploit_cve_2025_31324_sap_netviewer_webshell_uploaded.yml` | Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules-emerging-threats/2025/Exploits/CVE-2025-4427/web_invanti_epmm_cve_2025_4427_and_cve_2025_4428.yml` | Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules-emerging-threats/2025/Exploits/CVE-2025-55182/proc_creation_lnx_exploit_cve_2025_55182_susp_nodejs_server_child_process.yml` | Swachchhanda Shrawan Poudel (Nextron Systems), Nasreddine Bencherchali |
| `rules-emerging-threats/2025/Exploits/CVE-2025-55182/proc_creation_win_exploit_cve_2025_55182_susp_nodejs_server_child_process.yml` | Swachchhanda Shrawan Poudel (Nextron Systems), Nasreddine Bencherchali |
| `rules-emerging-threats/2025/Malware/Atomic-MacOS-Stealer/proc_creation_macos_malware_amos_curl_post.yml` | Jason Phang Vern - Onn, Robbin Ooi Zhen Heng (Gen Digital) |
| `rules-emerging-threats/2025/Malware/Shai-Hulud/proc_creation_lnx_mal_shai_hulud_malicious_node_bun_execution.yml` | Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules-emerging-threats/2025/Malware/Shai-Hulud/proc_creation_lnx_mal_shai_hulud_malicious_npm_package_installation.yml` | Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules-emerging-threats/2025/Malware/Shai-Hulud/proc_creation_win_mal_shai_hulud_malicious_npm_package_installation.yml` | Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules-emerging-threats/2026/Malware/TanStack-Supply-Chain/proc_creation_lnx_malware_tanstack_supply_chain.yml` | Leonardo Gasparini |
| `rules-emerging-threats/2026/Malware/TanStack-Supply-Chain/proc_creation_win_malware_tanstack_supply_chain.yml` | Leonardo Gasparini |
| `rules-emerging-threats/2026/TA/TeamPCP/proc_creation_lnx_teampcp_litellm_supply_chain_attack_indicators.yml` | Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules-threat-hunting/cloud/m365/audit/microsoft365_susp_email_forwarding_activity.yml` | RedCanary Team (idea), Harjot Singh @cyb3rjy0t |
| `rules-threat-hunting/windows/powershell/powershell_script/posh_ps_win_api_library_access.yml` | Nikita Nazarov, oscd.community, Nasreddine Bencherchali (Nextron Systems) |
| `rules-threat-hunting/windows/process_creation/proc_creation_win_wmic_recon_system_info.yml` | Joseliyo Sanchez, @Joseliyo_Jstnk |
| `rules-threat-hunting/windows/process_creation/proc_creation_win_wscript_cscript_script_exec.yml` | Michael Haag |
| `rules/category/antivirus/av_exploitation_framework.yml` | Florian Roth (Nextron Systems), Arnim Rupp |
| `rules/category/antivirus/av_hacktool.yml` | Florian Roth (Nextron Systems), Arnim Rupp |
| `rules/cloud/aws/cloudtrail/aws_sts_getcalleridentity_trufflehog.yml` | Adan Alvarez @adanalvarez |
| `rules/cloud/azure/activity_logs/azure_firewall_rule_collection_modified_or_deleted.yml` | Austin Songer @austinsonger |
| `rules/cloud/azure/audit_logs/azure_app_owner_added.yml` | Mark Morowczynski '@markmorow', Bailey Bercik '@baileybercik' |
| `rules/cloud/azure/identity_protection/azure_identity_protection_password_spray.yml` | Mark Morowczynski '@markmorow', Gloria Lee, '@gleeiamglo' |
| `rules/cloud/gcp/audit/gcp_service_account_modified.yml` | Austin Songer @austinsonger |
| `rules/linux/auditd/execve/lnx_auditd_network_sniffing.yml` | Timur Zinniatullin, oscd.community |
| `rules/linux/builtin/lnx_shellshock.yml` | Florian Roth (Nextron Systems) |
| `rules/linux/process_creation/proc_creation_lnx_clear_syslog.yml` | Max Altgelt (Nextron Systems), Roberto Rodriguez (Cyb3rWard0g), OTR (Open Threat Research), MSTIC |
| `rules/linux/process_creation/proc_creation_lnx_git_shell_execution.yml` | Li Ling, Andy Parkidomo, Robert Rakowski, Blake Hartstein (Bloomberg L.P.) |
| `rules/linux/process_creation/proc_creation_lnx_install_suspicious_packages.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/linux/process_creation/proc_creation_lnx_perl_reverse_shell.yml` | @d4ns4n_, Nasreddine Bencherchali (Nextron Systems) |
| `rules/linux/process_creation/proc_creation_lnx_php_reverse_shell.yml` | @d4ns4n_ |
| `rules/linux/process_creation/proc_creation_lnx_remove_package.yml` | Tuan Le (NCSGroup), Nasreddine Bencherchali (Nextron Systems) |
| `rules/linux/process_creation/proc_creation_lnx_susp_container_residence_discovery.yml` | Seth Hanford |
| `rules/macos/process_creation/proc_creation_macos_gui_input_capture.yml` | remotephone, oscd.community |
| `rules/macos/process_creation/proc_creation_macos_local_account.yml` | Alejandro Ortuno, oscd.community |
| `rules/macos/process_creation/proc_creation_macos_local_groups.yml` | Ömer Günal, Alejandro Ortuno, oscd.community |
| `rules/macos/process_creation/proc_creation_macos_susp_browser_child_process.yml` | Sohan G (D4rkCiph3r) |
| `rules/macos/process_creation/proc_creation_macos_tail_base64_decode_from_image.yml` | Joseliyo Sanchez, @Joseliyo_Jstnk |
| `rules/network/cisco/aaa/cisco_cli_crypto_actions.yml` | Austin Clark |
| `rules/network/zeek/zeek_dns_nkn.yml` | Michael Portera (@mportatoes) |
| `rules/network/zeek/zeek_smb_converted_win_susp_psexec.yml` | Samir Bousseaden, @neu5ron, Tim Shelton |
| `rules/web/proxy_generic/proxy_hktl_cobalt_strike_malleable_c2_requests.yml` | Markus Neis, Florian Roth (Nextron Systems) |
| `rules/web/proxy_generic/proxy_raw_paste_service_access.yml` | Florian Roth (Nextron Systems) |
| `rules/web/proxy_generic/proxy_ua_apt.yml` | Florian Roth (Nextron Systems), Markus Neis |
| `rules/web/proxy_generic/proxy_ua_malware.yml` | Florian Roth (Nextron Systems), X__Junior (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/builtin/application/esent/win_esent_ntdsutil_abuse_susp_location.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/builtin/application/msiinstaller/win_msi_install_from_web.yml` | Stamatis Chatzimangou |
| `rules/windows/builtin/appxdeployment_server/win_appxpackaging_server_full_trust_package_installation.yml` | Michael Haag, Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/builtin/ldap/win_ldap_recon.yml` | Adeem Mawani |
| `rules/windows/builtin/security/win_security_cobaltstrike_service_installs.yml` | Florian Roth (Nextron Systems), Wojciech Lesicki |
| `rules/windows/builtin/security/win_security_explicit_credential_local_logon.yml` | Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/builtin/security/win_security_pcap_drivers.yml` | Cian Heasley |
| `rules/windows/builtin/security/win_security_susp_opened_encrypted_zip_filename.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/builtin/security/win_security_susp_scheduled_task_delete_or_disable.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/builtin/security/win_security_user_logoff.yml` | frack113 |
| `rules/windows/builtin/smbserver/connectivity/win_smbserver_connectivity_unsigned_and_unencrypted_share_connection.yml` | Mohamed Abdelghani |
| `rules/windows/builtin/system/service_control_manager/win_system_cobaltstrike_service_installs.yml` | Florian Roth (Nextron Systems), Wojciech Lesicki |
| `rules/windows/builtin/system/service_control_manager/win_system_susp_rtcore64_service_install.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/builtin/taskscheduler/win_taskscheduler_susp_schtasks_delete_or_disable.yml` | frack113 |
| `rules/windows/builtin/wmi/win_wmi_activity_nteventlogfile_cleareventlog.yml` | Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/dns_query/dns_query_win_susp_external_ip_lookup.yml` | Brandon George (blog post), Thomas Patzke |
| `rules/windows/driver_load/driver_load_win_pua_system_informer.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/driver_load/driver_load_win_vuln_drivers.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/file/file_access/file_access_win_susp_process_access_browser_cred_files.yml` | frack113, X__Junior (Nextron Systems), Swachchhanda Shrawan Poudel (Nextron Systems), Parth-FourCore |
| `rules/windows/file/file_delete/file_delete_win_delete_tomcat_logs.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/file/file_event/file_event_win_creation_system_file.yml` | Sander Wiebing, Tim Shelton, Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/file/file_event/file_event_win_cred_dump_tools_dropped_files.yml` | Teymur Kheirkhabarov, oscd.community |
| `rules/windows/file/file_event/file_event_win_lsass_default_dump_file_names.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/file/file_event/file_event_win_office_startup_persistence.yml` | Max Altgelt (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/file/file_event/file_event_win_office_uncommon_file_startup.yml` | frack113, Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/file/file_event/file_event_win_powershell_exploit_scripts.yml` | Markus Neis, Nasreddine Bencherchali (Nextron Systems), Mustafa Kaan Demir, Georg Lauenstein |
| `rules/windows/file/file_event/file_event_win_sam_dump.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/file/file_event/file_event_win_shell_write_susp_directory.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/file/file_event/file_event_win_susp_double_extension.yml` | Nasreddine Bencherchali (Nextron Systems), frack113 |
| `rules/windows/file/file_event/file_event_win_susp_homoglyph_filename.yml` | Micah Babinski, @micahbabinski |
| `rules/windows/file/file_event/file_event_win_susp_right_to_left_override_extension_spoofing.yml` | Jonathan Peters (Nextron Systems), Florian Roth (Nextron Systems), Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/file/file_event/file_event_win_susp_teamviewer_remote_session.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/image_load/image_load_clfs_load.yml` | X__Junior |
| `rules/windows/image_load/image_load_dll_rstrtmgr_suspicious_load.yml` | Luc Génaux |
| `rules/windows/image_load/image_load_side_load_abused_dlls_susp_paths.yml` | X__Junior (Nextron Systems) |
| `rules/windows/image_load/image_load_side_load_vcruntime140.yml` | Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/image_load/image_load_susp_offreg_dll_load.yml` | Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/network_connection/net_connection_win_adws_unusual_connection.yml` | @kostastsale |
| `rules/windows/network_connection/net_connection_win_domain_dead_drop_resolvers.yml` | Sorina Ionescu, X__Junior (Nextron Systems) |
| `rules/windows/network_connection/net_connection_win_domain_external_ip_lookup.yml` | Janantha Marasinghe, Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/network_connection/net_connection_win_office_outbound_non_local_ip.yml` | Christopher Peacock '@securepeacock', SCYTHE '@scythe_io', Florian Roth (Nextron Systems), Tim Shelton, Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/network_connection/net_connection_win_rundll32_net_connections.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/pipe_created/pipe_created_hktl_efspotato.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/powershell/powershell_module/posh_pm_exploit_scripts.yml` | frack113, Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/powershell/powershell_module/posh_pm_malicious_commandlets.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/powershell/powershell_module/posh_pm_susp_invocation_specific.yml` | Florian Roth (Nextron Systems), Jonhnathan Ribeiro |
| `rules/windows/powershell/powershell_script/posh_ps_aadinternals_cmdlets_execution.yml` | Austin Songer (@austinsonger), Nasreddine Bencherchali (Nextron Systems), Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/powershell/powershell_script/posh_ps_access_to_browser_login_data.yml` | frack113 |
| `rules/windows/powershell/powershell_script/posh_ps_active_directory_module_dll_import.yml` | frack113, Nasreddine Bencherchali |
| `rules/windows/powershell/powershell_script/posh_ps_automated_collection.yml` | frack113 |
| `rules/windows/powershell/powershell_script/posh_ps_cmdlet_scheduled_task.yml` | frack113 |
| `rules/windows/powershell/powershell_script/posh_ps_computer_discovery_get_adcomputer.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/powershell/powershell_script/posh_ps_cor_profiler.yml` | frack113 |
| `rules/windows/powershell/powershell_script/posh_ps_disable_windows_optional_feature.yml` | frack113 |
| `rules/windows/powershell/powershell_script/posh_ps_mailboxexport_share.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/powershell/powershell_script/posh_ps_malicious_commandlets.yml` | Sean Metcalf, Florian Roth, Bartlomiej Czyz @bczyz1, oscd.community, Nasreddine Bencherchali, Tim Shelton, Mustafa Kaan Demir, Georg Lauenstein, Max Altgelt, Tobias Michalski, Austin Songer |
| `rules/windows/powershell/powershell_script/posh_ps_modify_group_policy_settings.yml` | frack113 |
| `rules/windows/powershell/powershell_script/posh_ps_nishang_malicious_commandlets.yml` | Alec Costello |
| `rules/windows/powershell/powershell_script/posh_ps_sensitive_file_discovery.yml` | frack113 |
| `rules/windows/powershell/powershell_script/posh_ps_susp_clear_eventlog.yml` | Nasreddine Bencherchali (Nextron Systems), Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/powershell/powershell_script/posh_ps_susp_invocation_specific.yml` | Florian Roth (Nextron Systems), Jonhnathan Ribeiro |
| `rules/windows/powershell/powershell_script/posh_ps_susp_mail_acces.yml` | frack113 |
| `rules/windows/powershell/powershell_script/posh_ps_web_request_cmd_and_cmdlets.yml` | James Pemberton / @4A616D6573 |
| `rules/windows/powershell/powershell_script/posh_ps_win_api_susp_access.yml` | Nasreddine Bencherchali (Nextron Systems), Nikita Nazarov, oscd.community |
| `rules/windows/powershell/powershell_script/posh_ps_wmi_unquoted_service_search.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_access/proc_access_win_hktl_generic_access.yml` | Nasreddine Bencherchali (Nextron Systems), Swachchhanda Shrawan Poudel |
| `rules/windows/process_creation/proc_creation_win_addinutil_suspicious_cmdline.yml` | Nasreddine Bencherchali (Nextron Systems), Michael McKinley (@McKinleyMike), Tony Latteri (@TheLatteri) |
| `rules/windows/process_creation/proc_creation_win_autorun_registry_modified_via_wmic.yml` | Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_bcdedit_boot_conf_tamper.yml` | E.M. Anhaus (originally from Atomic Blue Detections, Endgame), oscd.community |
| `rules/windows/process_creation/proc_creation_win_bcdedit_susp_execution.yml` | @neu5ron |
| `rules/windows/process_creation/proc_creation_win_bitsadmin_download_susp_extensions.yml` | Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_cloudflared_quicktunnel_execution.yml` | Sajid Nawaz Khan |
| `rules/windows/process_creation/proc_creation_win_cmd_redirection_susp_folder.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_cmd_type_arbitrary_file_download.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_csc_susp_dynamic_compilation.yml` | Florian Roth (Nextron Systems), X__Junior (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_csc_susp_parent.yml` | Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems), X__Junior (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_curl_susp_download.yml` | Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_curl_upload_file_sharing_websites.yml` | Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_driverquery_usage.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_dtrace_kernel_dump.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_expand_cabinet_files.yml` | Bhabesh Raj, X__Junior (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_findstr_recon_everyone.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_findstr_recon_pipe_output.yml` | Nasreddine Bencherchali (Nextron Systems), frack113 |
| `rules/windows/process_creation/proc_creation_win_hktl_covenant.yml` | Florian Roth (Nextron Systems), Jonhnathan Ribeiro, oscd.community |
| `rules/windows/process_creation/proc_creation_win_hktl_crackmapexec_execution.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_hktl_empire_powershell_launch.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_hktl_impacket_lateral_movement.yml` | Ecco, oscd.community, Jonhnathan Ribeiro, Tim Rauch |
| `rules/windows/process_creation/proc_creation_win_hktl_krbrelay.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_hktl_lazagne.yml` | Nasreddine Bencherchali, Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_hktl_safetykatz.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_hktl_sharpevtmute.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_hktl_zipexec.yml` | frack113 |
| `rules/windows/process_creation/proc_creation_win_lolbin_pester_1.yml` | Julia Fomina, oscd.community |
| `rules/windows/process_creation/proc_creation_win_lolbin_susp_sqldumper_activity.yml` | Kirill Kiryanov, oscd.community |
| `rules/windows/process_creation/proc_creation_win_lsa_ppl_protection_setting_modification_via_cli.yml` | Florian Roth (Nextron Systems), Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_mmc_rlo_abuse_pattern.yml` | Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_mstsc_run_local_rpd_file_susp_parent.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_netsh_fw_allow_program_in_susp_location.yml` | Sander Wiebing, Jonhnathan Ribeiro, Daniil Yugoslavskiy, oscd.community |
| `rules/windows/process_creation/proc_creation_win_netsh_fw_disable.yml` | Fatih Sirin |
| `rules/windows/process_creation/proc_creation_win_netsh_fw_enable_group_rule.yml` | frack113 |
| `rules/windows/process_creation/proc_creation_win_plink_susp_tunneling.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_powershell_aadinternals_cmdlets_execution.yml` | Austin Songer (@austinsonger), Nasreddine Bencherchali (Nextron Systems), Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml` | Florian Roth (Nextron Systems), Markus Neis, Jonhnathan Ribeiro, Daniil Yugoslavskiy, Anton Kutepov, oscd.community |
| `rules/windows/process_creation/proc_creation_win_powershell_cmdline_reversed_strings.yml` | Teymur Kheirkhabarov (idea), Vasiliy Burov (rule), oscd.community, Tim Shelton |
| `rules/windows/process_creation/proc_creation_win_powershell_download_iex.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_powershell_encoding_patterns.yml` | Teymur Kheirkhabarov (idea), Vasiliy Burov (rule), oscd.community, Tim Shelton |
| `rules/windows/process_creation/proc_creation_win_powershell_getprocess_lsass.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_powershell_hide_services_via_set_service.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_powershell_iex_patterns.yml` | Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_powershell_invocation_specific.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_powershell_malicious_cmdlets.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_powershell_remotefxvgpudisablement_abuse.yml` | frack113 |
| `rules/windows/process_creation/proc_creation_win_powershell_susp_parameter_variation.yml` | Florian Roth (Nextron Systems), Daniel Bohannon (idea), Roberto Rodriguez (Fix) |
| `rules/windows/process_creation/proc_creation_win_pua_advancedrun.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_pua_ngrok.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_pua_pingcastle.yml` | Nasreddine Bencherchali (Nextron Systems), frack113 |
| `rules/windows/process_creation/proc_creation_win_pua_pingcastle_script_parent.yml` | Nasreddine Bencherchali (Nextron Systems), X__Junior (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_pua_rclone_execution.yml` | Bhabesh Raj, Sittikorn S, Aaron Greetham (@beardofbinary) - NCC Group |
| `rules/windows/process_creation/proc_creation_win_pua_restic.yml` | Nounou Mbeiri, Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_reg_bitlocker.yml` | frack113 |
| `rules/windows/process_creation/proc_creation_win_reg_desktop_background_change.yml` | Stephen Lincoln @slincoln-aiq (AttackIQ) |
| `rules/windows/process_creation/proc_creation_win_reg_enumeration_for_credentials_in_registry.yml` | frack113 |
| `rules/windows/process_creation/proc_creation_win_reg_modify_group_policy_settings.yml` | frack113 |
| `rules/windows/process_creation/proc_creation_win_reg_screensaver.yml` | frack113 |
| `rules/windows/process_creation/proc_creation_win_reg_windows_defender_tamper.yml` | Florian Roth (Nextron Systems), Swachchhanda Shrawan Poudel, Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_registry_office_disable_python_security_warnings.yml` | @Kostastsale |
| `rules/windows/process_creation/proc_creation_win_regsvr32_flags_anomaly.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_regsvr32_uncommon_extension.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_renamed_adfind.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_renamed_autohotkey.yml` | Nasreddine Bencherchali |
| `rules/windows/process_creation/proc_creation_win_renamed_binary.yml` | Matthew Green @mgreen27, Ecco, James Pemberton @4A616D6573, oscd.community, Andreas Hunkeler (@Karneades) |
| `rules/windows/process_creation/proc_creation_win_renamed_binary_highly_relevant.yml` | Matthew Green - @mgreen27, Florian Roth (Nextron Systems), frack113 |
| `rules/windows/process_creation/proc_creation_win_renamed_cloudflared.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_renamed_curl.yml` | X__Junior (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_renamed_ftp.yml` | Victor Sergeev, oscd.community |
| `rules/windows/process_creation/proc_creation_win_renamed_msdt.yml` | pH-T (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_renamed_pingcastle.yml` | Nasreddine Bencherchali (Nextron Systems), X__Junior (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_rundll32_keymgr.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_rundll32_process_dump_via_comsvcs.yml` | Florian Roth (Nextron Systems), Modexp, Nasreddine Bencherchali (Nextron Systems), Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_rundll32_susp_activity.yml` | juju4, Jonhnathan Ribeiro, oscd.community, Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_rundll32_susp_execution_with_image_extension.yml` | Hieu Tran |
| `rules/windows/process_creation/proc_creation_win_rundll32_susp_shellexec_execution.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_rundll32_susp_shellexec_ordinal_execution.yml` | Swachchhanda Shrawan Poudel |
| `rules/windows/process_creation/proc_creation_win_sc_service_path_modification.yml` | Victor Sergeev, oscd.community, Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_sc_service_tamper_for_persistence.yml` | Sreeman |
| `rules/windows/process_creation/proc_creation_win_schtasks_disable.yml` | frack113, Nasreddine Bencherchali (Nextron Systems), X__Junior |
| `rules/windows/process_creation/proc_creation_win_schtasks_env_folder.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_squirrel_proxy_execution.yml` | Nasreddine Bencherchali (Nextron Systems), Karneades / Markus Neis, Jonhnathan Ribeiro, oscd.community |
| `rules/windows/process_creation/proc_creation_win_susp_always_install_elevated_windows_installer.yml` | Teymur Kheirkhabarov (idea), Mangatas Tondang (rule), oscd.community |
| `rules/windows/process_creation/proc_creation_win_susp_automated_collection.yml` | frack113 |
| `rules/windows/process_creation/proc_creation_win_susp_copy_lateral_movement.yml` | Florian Roth (Nextron Systems), oscd.community, Teymur Kheirkhabarov @HeirhabarovT, Zach Stanford @svch0st, Nasreddine Bencherchali |
| `rules/windows/process_creation/proc_creation_win_susp_copy_system_dir.yml` | Florian Roth (Nextron Systems), Markus Neis, Tim Shelton (HAWK.IO), Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_susp_copy_system_dir_lolbin.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_susp_cross_user_process_spawn.yml` | Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_susp_disable_raccine.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_susp_emoji_usage_in_cli_1.yml` | @Kostastsale, TheDFIRReport |
| `rules/windows/process_creation/proc_creation_win_susp_emoji_usage_in_cli_2.yml` | @Kostastsale, TheDFIRReport |
| `rules/windows/process_creation/proc_creation_win_susp_emoji_usage_in_cli_3.yml` | @Kostastsale, TheDFIRReport |
| `rules/windows/process_creation/proc_creation_win_susp_emoji_usage_in_cli_4.yml` | @Kostastsale, TheDFIRReport |
| `rules/windows/process_creation/proc_creation_win_susp_etw_trace_evasion.yml` | @neu5ron, Florian Roth (Nextron Systems), Jonhnathan Ribeiro, oscd.community |
| `rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.yml` | Ecco, Daniil Yugoslavskiy, oscd.community, D3F7A5105, Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_susp_eventlog_content_recon.yml` | Nasreddine Bencherchali (Nextron Systems), X__Junior (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_susp_hiding_malware_in_fonts_folder.yml` | Sreeman |
| `rules/windows/process_creation/proc_creation_win_susp_homoglyph_cyrillic_lookalikes.yml` | Micah Babinski, @micahbabinski |
| `rules/windows/process_creation/proc_creation_win_susp_inline_win_api_access.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_susp_local_system_owner_account_discovery.yml` | Timur Zinniatullin, Daniil Yugoslavskiy, oscd.community |
| `rules/windows/process_creation/proc_creation_win_susp_lsass_dmp_cli_keywords.yml` | E.M. Anhaus, Tony Lambert, oscd.community, Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_susp_ntds.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_susp_script_exec_from_env_folder.yml` | Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_susp_service_tamper.yml` | Nasreddine Bencherchali (Nextron Systems), frack113 , X__Junior (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_susp_shadow_copies_deletion.yml` | Florian Roth (Nextron Systems), Michael Haag, Teymur Kheirkhabarov, Daniil Yugoslavskiy, oscd.community, Andreas Hunkeler (@Karneades) |
| `rules/windows/process_creation/proc_creation_win_svchost_masqueraded_execution.yml` | Swachchhanda Shrawan Poudel |
| `rules/windows/process_creation/proc_creation_win_svchost_uncommon_command_line_flags.yml` | Liran Ravich |
| `rules/windows/process_creation/proc_creation_win_sysinternals_procdump_evasion.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_sysinternals_psexec_paexec_escalate_system.yml` | Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_uac_bypass_ntfs_reparse_point.yml` | Christian Burkard (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_vscode_tunnel_execution.yml` | Nasreddine Bencherchali (Nextron Systems), citron_ninja |
| `rules/windows/process_creation/proc_creation_win_vscode_tunnel_renamed_execution.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_vscode_tunnel_service_install.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_webshell_hacking.yml` | Florian Roth (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_webshell_susp_process_spawned_from_webserver.yml` | Thomas Patzke, Florian Roth (Nextron Systems), Zach Stanford @svch0st, Tim Shelton, Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_wget_download_susp_locations.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_where_browser_data_recon.yml` | frack113, Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_wmic_recon_volume.yml` | Stephen Lincoln '@slincoln-aiq' (AttackIQ) |
| `rules/windows/process_creation/proc_creation_win_wmic_uninstall_security_products.yml` | Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_wscript_cscript_mshta_dropper.yml` | Margaritis Dimitrios (idea), Florian Roth (Nextron Systems), oscd.community, Nasreddine Bencherchali (Nextron Systems), Dave Johnson |
| `rules/windows/process_creation/proc_creation_win_wsl_kali_linux_usage.yml` | Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/process_creation/proc_creation_win_wusa_susp_parent_execution.yml` | X__Junior (Nextron Systems) |
| `rules/windows/registry/registry_delete/registry_delete_removal_amsi_registry_key.yml` | frack113 |
| `rules/windows/registry/registry_delete/registry_delete_removal_com_hijacking_registry_key.yml` | Roberto Rodriguez (Cyb3rWard0g), OTR (Open Threat Research) |
| `rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_common.yml` | Victor Sergeev, Daniil Yugoslavskiy, Gleb Sukhodolskiy, Timur Zinniatullin, oscd.community, Tim Shelton, frack113 (split), wagga (name) |
| `rules/windows/registry/registry_set/registry_set_bypass_uac_using_eventviewer.yml` | frack113 |
| `rules/windows/registry/registry_set/registry_set_bypass_uac_using_silentcleanup_task.yml` | frack113, Nextron Systems |
| `rules/windows/registry/registry_set/registry_set_change_rdp_port.yml` | frack113 |
| `rules/windows/registry/registry_set/registry_set_change_security_zones.yml` | frack113 |
| `rules/windows/registry/registry_set/registry_set_cobaltstrike_service_installs.yml` | Wojciech Lesicki |
| `rules/windows/registry/registry_set/registry_set_disable_autologger_sessions.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/registry/registry_set/registry_set_disable_windows_event_log_access.yml` | X__Junior |
| `rules/windows/registry/registry_set/registry_set_ime_suspicious_paths.yml` | X__Junior (Nextron Systems) |
| `rules/windows/registry/registry_set/registry_set_netsh_help_dll_persistence_susp_location.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/registry/registry_set/registry_set_persistence_com_key_linking.yml` | Kutepov Anton, oscd.community |
| `rules/windows/registry/registry_set/registry_set_provisioning_command_abuse.yml` | Swachchhanda Shrawan Poudel |
| `rules/windows/registry/registry_set/registry_set_pua_sysinternals_renamed_execution_via_eula.yml` | Nasreddine Bencherchali (Nextron Systems) |
| `rules/windows/registry/registry_set/registry_set_susp_run_key_img_folder.yml` | Florian Roth (Nextron Systems), Markus Neis, Sander Wiebing, Swachchhanda Shrawan Poudel (Nextron Systems) |
| `rules/windows/registry/registry_set/registry_set_terminal_server_tampering.yml` | Samir Bousseaden, David ANDRE, Roberto Rodriguez @Cyb3rWard0g, Nasreddine Bencherchali |
| `rules/windows/sysmon/sysmon_config_modification.yml` | frack113 |
