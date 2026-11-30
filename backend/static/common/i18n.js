/**
 * PromptGuard AI — Shared Internationalization (i18n) Engine
 *
 * Supported Locales:
 * - en: English (Default)
 * - bn: বাংলা (Bangla)
 *
 * Zero-DOM-XSS:
 * - Exclusively uses DOM textContent and setAttribute.
 * - Strictly ZERO .innerHTML, .outerHTML, or insertAdjacentHTML.
 */
"use strict";

const PG_I18N = {
  en: {
    // Brand & Navigation
    brand_name: "PromptGuard",
    brand_sub: "LLM Security Gateway",
    nav_workspace: "← Workspace (/)",
    nav_detector: "Live Detector",
    nav_developer: "Developer Portal",
    nav_settings: "Security & Settings",
    nav_signin: "Sign In",
    nav_register: "Get Started",
    nav_signout: "Sign Out",
    theme_dark: "Dark Theme",
    theme_light: "Light Theme",
    lang_toggle_label: "বাং",
    lang_name: "English",

    // Common Buttons & Statuses
    btn_save: "Save Changes",
    btn_cancel: "Cancel",
    btn_dismiss: "Dismiss",
    btn_confirm: "Confirm",
    btn_delete: "Delete",
    btn_close: "Close",
    btn_copy: "Copy",
    btn_copied: "Copied!",
    status_loading: "Loading...",
    status_success: "Success",
    status_error: "Error",

    // Auth Pages & Modal
    auth_signin_title: "Sign in to PromptGuard",
    auth_signin_sub: "Enterprise-grade prompt injection defense console",
    auth_register_title: "Create your Account",
    auth_register_sub: "Get API keys, team telemetry, and active defenses",
    auth_email_label: "Email Address",
    auth_password_label: "Password",
    auth_confirm_password: "Confirm Password",
    auth_remember_me: "Remember this device for 30 days",
    auth_forgot_password: "Forgot password?",
    auth_or_divider: "Or continue with",
    auth_google_btn: "Sign in with Google",
    auth_google_unconfigured: "Google OAuth is not configured on this server",
    auth_magic_link_tab: "Magic Link",
    auth_magic_link_btn: "Send Magic Link",
    auth_magic_link_sent: "Magic link sent! Check your inbox or dev_mail.log",
    auth_verify_email_title: "Verify your Email",
    auth_verify_email_sub: "Confirming your email address...",
    auth_reset_pwd_title: "Reset your Password",
    auth_reset_pwd_sub: "Enter your email to receive recovery instructions",
    auth_totp_title: "Two-Factor Verification",
    auth_totp_sub: "Enter the 6-digit code from your authenticator app",
    auth_pwd_weak: "Weak",
    auth_pwd_fair: "Fair",
    auth_pwd_good: "Good",
    auth_pwd_strong: "Strong",

    // Settings Dashboard Tabs
    settings_title: "Security & Account Settings",
    settings_sub: "Manage multi-device sessions, 2FA, guardrails, appearance, and privacy data",
    tab_profile: "Profile & Identity",
    tab_appearance: "Appearance & Preferences",
    tab_security: "Security & 2FA",
    tab_guardrails: "AI Guardrails & Alerts",
    tab_privacy: "Data & Privacy",

    // Tab 1: Profile & Identity
    avatar_studio_title: "Avatar Studio",
    avatar_studio_desc: "Personalize your security avatar across the workspace and API events",
    avatar_photo_title: "Analyst Photo",
    avatar_photo_sub: "PNG, JPEG, or WebP up to 10 MB. SVG and script elements strictly rejected.",
    avatar_upload_btn: "Upload New Photo",
    avatar_remove_btn: "Remove Photo",
    avatar_preset_label: "Color Presets:",
    profile_credentials_title: "Identity & Workspace Profile",
    profile_credentials_desc: "Your verified identity and workspace configuration",
    label_email: "Email Address",
    label_role: "Assigned Role",
    label_providers: "Connected Identity Providers",
    label_full_name: "Full Name",
    label_username: "Username Handle (@)",
    label_role_title: "Role / Job Title",
    label_organization: "Organization / Team",
    label_timezone: "Timezone",
    label_bio: "Bio & Analyst Notes",
    btn_save_profile: "Save Profile Changes",
    connected_methods_title: "Connected Sign-In Methods",
    connected_methods_desc: "Manage credentials and federated identities linked to this profile",

    // Tab 2: Appearance & Preferences
    theme_style_title: "Theme & Visual Style",
    theme_style_desc: "Choose your preferred workspace aesthetic and contrast profile",
    theme_obsidian_title: "Obsidian Dark",
    theme_obsidian_desc: "Deep carbon workspace optimized for low-light security operations",
    theme_platinum_title: "Platinum Light",
    theme_platinum_desc: "High-contrast daylight theme for documentation and review",
    theme_system_title: "System Automatic",
    theme_system_desc: "Synchronize dynamically with your operating system preferences",
    lang_locale_title: "Language & Localization",
    lang_locale_desc: "Select your interface language for prompts, alerts, and reports",
    lang_en_card: "English (EN) — Default International",
    lang_bn_card: "বাংলা (BN) — বাংলা ইন্টারফেস",
    workspace_exp_title: "Workspace Experience (Pro Controls)",
    workspace_exp_desc: "Interface density, default landing view, and accessibility preferences",
    density_label: "Interface Density",
    density_comfortable: "Comfortable (Default)",
    density_compact: "Compact SOC (High Information Density)",
    landing_label: "Default Landing View",
    landing_overview: "Overview",
    landing_detection: "Detection Center",
    landing_soc: "SOC Monitoring",
    a11y_motion_label: "Reduced Motion / High Contrast Mode",

    // Tab 3: Security & 2FA
    pwd_security_title: "Password & Sign-In Security",
    pwd_security_desc: "Update your master password or set one for OAuth sign-in",
    label_current_pwd: "Current Password",
    label_new_pwd: "New Password",
    label_confirm_pwd: "Confirm New Password",
    btn_update_pwd: "Update Password",
    btn_set_pwd: "Set Account Password",
    settings_2fa_title: "Two-Factor Authentication (TOTP 2FA)",
    settings_2fa_desc: "Protect your account against credential theft using RFC 6238 TOTP",
    settings_2fa_enable_btn: "Manage 2FA",
    settings_2fa_disable_btn: "Disable 2FA",
    settings_sessions_title: "Active Devices & Sessions",
    settings_sessions_sub: "Devices and browsers currently authorized on your account",
    settings_revoke_btn: "Revoke",
    settings_revoke_all_btn: "Sign Out All Other Devices",
    activity_log_title: "Personal Security Activity Log",
    activity_log_desc: "Live audit trail of your last 20 account security events",

    // Tab 4: AI Guardrails & Alerts
    guardrails_title: "AI Guardrails & Telemetry Policy",
    guardrails_desc: "Configure automated prompt sanitization, enforcement thresholds, and security alerts",
    enforcement_mode_title: "Default Policy Enforcement Mode",
    mode_monitor_title: "Monitor / Warn",
    mode_monitor_desc: "Flag suspicious injections in telemetry without blocking prompt execution",
    mode_sanitize_title: "Auto-Sanitize",
    mode_sanitize_desc: "Strip instruction overrides and masking tokens before passing to LLM",
    mode_strict_title: "Strict Block",
    mode_strict_desc: "Immediately reject any prompt exceeding high risk score (0.50)",
    notifications_title: "Real-Time Threat Notifications",
    notif_toast: "Critical Threat Browser Toasts",
    notif_device: "New Device Sign-In Security Alerts",
    notif_rate_limit: "API Rate-Limit Warnings",
    notif_digest: "Weekly Security Posture Digest",
    retention_title: "Telemetry & Audit Retention Policy",
    retention_7d: "7 Days (Recommended for SOC)",
    retention_30d: "30 Days",
    retention_90d: "90 Days (Enterprise Compliance)",
    retention_persistent: "Local Persistent (Until Cleared)",
    btn_save_guardrails: "Save Guardrail Preferences",

    // Tab 5: Data & Privacy
    settings_privacy_title: "Data & Privacy (GDPR Compliance)",
    settings_privacy_desc: "Download complete account data or exercise the right to erasure",
    export_account_title: "Download Full Account Data (JSON)",
    export_account_desc: "Download your profile record, API keys count, and workspace configuration.",
    settings_export_btn: "Export Account Data",
    export_log_title: "Download Personal Security Log (JSON)",
    export_log_desc: "Download your complete immutable authentication and security audit trail.",
    btn_export_log: "Export Security Log",
    danger_zone_title: "Danger Zone — Account Erasure",
    danger_zone_desc: "Permanently delete your profile, credentials, and all associated sessions.",
    settings_delete_title: "Delete Account",
    settings_delete_btn: "Permanently Delete Account",

    // Developer Portal
    dev_title: "Developer Portal",
    dev_sub: "API keys, programmatic scan endpoints, webhooks, and analytics",
    dev_tab_keys: "API Keys",
    dev_tab_analytics: "Analytics & Quota",
    dev_tab_blocks: "Blocked Threats",
    dev_tab_webhooks: "Webhooks",
    dev_tab_docs: "SDKs & Docs",
    dev_create_key_btn: "Generate New API Key",
    dev_create_key_title: "Create Developer API Key",
    dev_key_name_label: "Key Name",
    dev_key_type_label: "Key Type",
    dev_key_tier_label: "Rate Limit Tier",
    dev_key_created_title: "API Key Created Successfully",
    dev_key_one_time_notice: "Copy this key now. For your security, it will NEVER be displayed again.",
    dev_revoke_key_btn: "Revoke Key",
    dev_quota_title: "Rate Limit & Quota Usage",
    dev_total_scans: "Total Scans",
    dev_total_blocked: "Blocked Attacks",
    dev_block_rate: "Block Rate",
    dev_avg_latency: "Avg Latency",
    dev_blocks_title: "Real-Time Attack Log",
    dev_blocks_filter_all: "All Severities",
    dev_blocks_filter_critical: "Critical Only",
    dev_blocks_filter_high: "High Only",
    dev_blocks_filter_medium: "Medium Only",
    dev_blocks_export_csv: "Export CSV (Formula-Safe)",
    dev_unblock_btn: "Unblock Key",
    dev_webhooks_title: "Outbound Security Webhooks",
    dev_register_webhook_btn: "Add Webhook",
    dev_test_ping_btn: "Send Test Ping",
    dev_view_deliveries_btn: "View Deliveries",
    dev_docs_title: "Quick Integration Guide",
    dev_docs_python: "Python SDK",
    dev_docs_js: "JavaScript / Node.js SDK",
    dev_docs_curl: "cURL REST API",
    dev_tab_extension: "Chrome Extension (MV3)",
    dev_ext_title: "PromptGuard AI Browser Extension (Manifest V3)",
    dev_ext_subtitle: "Real-time prompt injection interception for ChatGPT, Claude, and Gemini",
    dev_ext_platforms: "Supported LLMs: ChatGPT (chatgpt.com), Claude (claude.ai), Google Gemini (gemini.google.com)",
    dev_ext_mode_notice: "Default Policy: Warn (Monitor Mode). Offline local API instances never block user prompts by default.",
    dev_ext_privacy_notice: "Privacy Guarantee: Zero raw prompts stored in chrome.storage. Complies strictly with MV3 least privilege.",
    dev_ext_steps_title: "Installation Guide (Load Unpacked)",
    dev_ext_step1: "1. Download the extension ZIP archive below or locate the /extension directory in your repository root.",
    dev_ext_step2: "2. Open Google Chrome and navigate to chrome://extensions in your address bar.",
    dev_ext_step3: "3. Enable Developer mode toggle in the top-right corner of the extensions page.",
    dev_ext_step4: "4. Click 'Load unpacked' and select the extension/ directory (or extract the downloaded ZIP).",
    dev_ext_download_btn: "Download Extension (.zip)",
    dev_ext_quick_tip: "Tip: Use the right-click context menu on any webpage to scan selected text instantly.",
  },

  bn: {
    // Brand & Navigation
    brand_name: "প্রম্পটগার্ড",
    brand_sub: "এলএলএম সিকিউরিটি গেটওয়ে",
    nav_workspace: "← ওয়ার্কস্পেস (/)",
    nav_detector: "লাইভ ডিটেক্টর",
    nav_developer: "ডেভেলপার পোর্টাল",
    nav_settings: "নিরাপত্তা ও সেটিংস",
    nav_signin: "লগ ইন",
    nav_register: "শুরু করুন",
    nav_signout: "সাইন আউট",
    theme_dark: "ডার্ক থিম",
    theme_light: "লাইট থিম",
    lang_toggle_label: "EN",
    lang_name: "বাংলা",

    // Common Buttons & Statuses
    btn_save: "পরিবর্তন সংরক্ষণ করুন",
    btn_cancel: "বাতিল",
    btn_dismiss: "খারিজ",
    btn_confirm: "নিশ্চিত করুন",
    btn_delete: "মুছে ফেলুন",
    btn_close: "বন্ধ করুন",
    btn_copy: "কপি করুন",
    btn_copied: "কপি সম্পন্ন!",
    status_loading: "লোড হচ্ছে...",
    status_success: "সফল",
    status_error: "ত্রুটি",

    // Auth Pages & Modal
    auth_signin_title: "প্রম্পটগার্ডে সাইন ইন করুন",
    auth_signin_sub: "এন্টারপ্রাইজ স্তরের প্রম্পট ইনজেকশন প্রতিরোধ কনসোল",
    auth_register_title: "নতুন অ্যাকাউন্ট তৈরি করুন",
    auth_register_sub: "এপিআই কী, টিম টেলিমেট্রি এবং সক্রিয় সুরক্ষা পান",
    auth_email_label: "ইমেইল ঠিকানা",
    auth_password_label: "পাসওয়ার্ড",
    auth_confirm_password: "পাসওয়ার্ড নিশ্চিত করুন",
    auth_remember_me: "৩০ দিনের জন্য এই ডিভাইসটি মনে রাখুন",
    auth_forgot_password: "পাসওয়ার্ড ভুলে গেছেন?",
    auth_or_divider: "অথবা এর মাধ্যমে প্রবেশ করুন",
    auth_google_btn: "গুগল দিয়ে সাইন ইন করুন",
    auth_google_unconfigured: "এই সার্ভারে গুগল ও-অথ সক্রিয় নেই",
    auth_magic_link_tab: "ম্যাজিক লিংক",
    auth_magic_link_btn: "ম্যাজিক লিংক পাঠান",
    auth_magic_link_sent: "ম্যাজিক লিংক পাঠানো হয়েছে! ইনবক্স অথবা dev_mail.log দেখুন",
    auth_verify_email_title: "ইমেইল যাচাই করুন",
    auth_verify_email_sub: "আপনার ইমেইল যাচাই করা হচ্ছে...",
    auth_reset_pwd_title: "পাসওয়ার্ড রিসেট করুন",
    auth_reset_pwd_sub: "পুনরুদ্ধারের নির্দেশনা পেতে আপনার ইমেইল প্রদান করুন",
    auth_totp_title: "দ্বি-স্তরীয় যাচাইকরণ (২এফএ)",
    auth_totp_sub: "আপনার প্রমাণীকরণ অ্যাপের ৬-সংখ্যার কোডটি প্রবেশ করান",
    auth_pwd_weak: "দুর্বল",
    auth_pwd_fair: "মোটামুটি",
    auth_pwd_good: "ভালো",
    auth_pwd_strong: "শক্তিশালী",

    // Settings Dashboard Tabs
    settings_title: "নিরাপত্তা ও অ্যাকাউন্ট সেটিংস",
    settings_sub: "একাধিক ডিভাইসের সেশন, ২এফএ, গার্ডরেইল, চেহারা ও গোপনীয়তা পরিচালনা করুন",
    tab_profile: "প্রোফাইল ও পরিচয়",
    tab_appearance: "চেহারা ও পছন্দ",
    tab_security: "নিরাপত্তা ও ২এফএ",
    tab_guardrails: "এআই গার্ডরেইল ও সতর্কতা",
    tab_privacy: "তথ্য ও গোপনীয়তা",

    // Tab 1: Profile & Identity
    avatar_studio_title: "অ্যাভাটার স্টুডিও",
    avatar_studio_desc: "ওয়ার্কস্পেস ও এপিআই ইভেন্টে আপনার সিকিউরিটি অ্যাভাটার কাস্টমাইজ করুন",
    avatar_photo_title: "বিশ্লেষক ছবি",
    avatar_photo_sub: "পিএনজি, জেপিইজি বা ওয়েবপি সর্বোচ্চ ১০ মেগাবাইট পর্যন্ত। এসভিজি ও স্ক্রিপ্ট উপাদান সম্পূর্ণ নিষিদ্ধ।",
    avatar_upload_btn: "নতুন ছবি আপলোড করুন",
    avatar_remove_btn: "ছবি সরান",
    avatar_preset_label: "রং প্রিসেট:",
    profile_credentials_title: "পরিচয় ও ওয়ার্কস্পেস প্রোফাইল",
    profile_credentials_desc: "আপনার যাচাইকৃত পরিচয় ও ওয়ার্কস্পেস কনফিগারেশন",
    label_email: "ইমেইল ঠিকানা",
    label_role: "নির্ধারিত ভূমিকা",
    label_providers: "সংযুক্ত পরিচয় সরবরাহকারী",
    label_full_name: "পুরো নাম",
    label_username: "ইউজারনেম হ্যান্ডেল (@)",
    label_role_title: "ভূমিকা / পদবি",
    label_organization: "প্রতিষ্ঠান / দল",
    label_timezone: "টাইমজোন",
    label_bio: "জীবনবৃত্তান্ত ও নোট",
    btn_save_profile: "প্রোফাইল সংরক্ষণ করুন",
    connected_methods_title: "সংযুক্ত সাইন-ইন মাধ্যম",
    connected_methods_desc: "এই প্রোফাইলের সাথে সংযুক্ত পরিচয়পত্র ও ফেডারেল আইডি পরিচালনা করুন",

    // Tab 2: Appearance & Preferences
    theme_style_title: "থিম ও ভিজ্যুয়াল স্টাইল",
    theme_style_desc: "আপনার পছন্দের নান্দনিকতা ও বৈসাদৃশ্য প্রোফাইল নির্বাচন করুন",
    theme_obsidian_title: "অবসিডিয়ান ডার্ক",
    theme_obsidian_desc: "কম আলোর সিকিউরিটি অপারেশনের জন্য অপ্টিমাইজ করা ডিপ কার্বন ওয়ার্কস্পেস",
    theme_platinum_title: "প্লাটিনাম লাইট",
    theme_platinum_desc: "নথিপত্র ও পর্যালোচনার জন্য উচ্চ-বৈসাদৃশ্যপূর্ণ দিনের আলো থিম",
    theme_system_title: "সিস্টেম অটোমেটিক",
    theme_system_desc: "আপনার অপারেটিং সিস্টেমের পছন্দের সাথে গতিশীলভাবে সিঙ্ক করুন",
    lang_locale_title: "ভাষা ও স্থানীয়করণ",
    lang_locale_desc: "প্রম্পট, সতর্কতা ও প্রতিবেদনের জন্য ইন্টারফেস ভাষা নির্বাচন করুন",
    lang_en_card: "English (EN) — Default International",
    lang_bn_card: "বাংলা (BN) — বাংলা ইন্টারফেস",
    workspace_exp_title: "ওয়ার্কস্পেস অভিজ্ঞতা (প্রো কন্ট্রোল)",
    workspace_exp_desc: "ইন্টারফেস ঘনত্ব, ডিফল্ট ল্যান্ডিং ভিউ এবং অ্যাক্সেসিবিলিটি পছন্দসমূহ",
    density_label: "ইন্টারফেস ঘনত্ব",
    density_comfortable: "স্বাচ্ছন্দ্যময় (ডিফল্ট)",
    density_compact: "কমপ্যাক্ট এসওসি (উচ্চ তথ্য ঘনত্ব)",
    landing_label: "ডিফল্ট ল্যান্ডিং ভিউ",
    landing_overview: "ওভারভিউ",
    landing_detection: "ডিটেকশন সেন্টার",
    landing_soc: "এসওসি মনিটরিং",
    a11y_motion_label: "হ্রাসকৃত মোশন / উচ্চ বৈসাদৃশ্য মোড",

    // Tab 3: Security & 2FA
    pwd_security_title: "পাসওয়ার্ড ও সাইন-ইন নিরাপত্তা",
    pwd_security_desc: "আপনার মূল পাসওয়ার্ড পরিবর্তন করুন অথবা ও-অথ সাইন-ইনের জন্য পাসওয়ার্ড সেট করুন",
    label_current_pwd: "বর্তমান পাসওয়ার্ড",
    label_new_pwd: "নতুন পাসওয়ার্ড",
    label_confirm_pwd: "নতুন পাসওয়ার্ড নিশ্চিত করুন",
    btn_update_pwd: "পাসওয়ার্ড আপডেট করুন",
    btn_set_pwd: "অ্যাকাউন্ট পাসওয়ার্ড সেট করুন",
    settings_2fa_title: "দ্বি-স্তরীয় প্রমাণীকরণ (২এফএ)",
    settings_2fa_desc: "RFC 6238 TOTP ব্যবহারের মাধ্যমে আপনার অ্যাকাউন্ট সুরক্ষিত রাখুন",
    settings_2fa_enable_btn: "২এফএ পরিচালনা",
    settings_2fa_disable_btn: "২এফএ বন্ধ করুন",
    settings_sessions_title: "সক্রিয় ডিভাইস ও সেশন",
    settings_sessions_sub: "আপনার অ্যাকাউন্টে অনুমোদিত বর্তমান ডিভাইস ও ব্রাউজারসমূহ",
    settings_revoke_btn: "বাতিল করুন",
    settings_revoke_all_btn: "অন্যান্য সকল ডিভাইস থেকে সাইন আউট করুন",
    activity_log_title: "ব্যক্তিগত নিরাপত্তা কার্যবিবরণী",
    activity_log_desc: "আপনার অ্যাকাউন্টের সাম্প্রতিক ২০টি নিরাপত্তা ইভেন্টের লাইভ অডিট ট্রেল",

    // Tab 4: AI Guardrails & Alerts
    guardrails_title: "এআই গার্ডরেইল ও টেলিমেট্রি পলিসি",
    guardrails_desc: "স্বয়ংক্রিয় প্রম্পট স্যানিটাইজেশন, প্রয়োগের মাত্রা ও নিরাপত্তা সতর্কতা কনফিগার করুন",
    enforcement_mode_title: "ডিফল্ট নীতি প্রয়োগ মোড",
    mode_monitor_title: "পর্যবেক্ষণ / সতর্কবার্তা",
    mode_monitor_desc: "প্রম্পট কার্যকর রোধ না করে টেলিমেট্রিতে সন্দেহজনক ইনজেকশন চিহ্নিত করুন",
    mode_sanitize_title: "স্বয়ংক্রিয় স্যানিটাইজ",
    mode_sanitize_desc: "এলএলএম-এ পাঠানোর আগে নির্দেশ লঙ্ঘন এবং মাস্কিং টোকেন সরিয়ে ফেলুন",
    mode_strict_title: "কঠোর ব্লক",
    mode_strict_desc: "উচ্চ ঝুঁকির মাত্রা (০.৫০) অতিক্রমকারী যেকোনো প্রম্পট অবিলম্বে বাতিল করুন",
    notifications_title: "রিয়েল-টাইম হুমকি বিজ্ঞপ্তি",
    notif_toast: "ক্রিটিক্যাল থ্রেট ব্রাউজার টোস্ট",
    notif_device: "নতুন ডিভাইস সাইন-ইন নিরাপত্তা সতর্কতা",
    notif_rate_limit: "এপিআই রেট লিমিট সতর্কবার্তা",
    notif_digest: "সাপ্তাহিক নিরাপত্তা ডাইজেস্ট",
    retention_title: "টেলিমেট্রি ও অডিট সংরক্ষণ নীতি",
    retention_7d: "৭ দিন (এসওসি-র জন্য প্রস্তাবিত)",
    retention_30d: "৩০ দিন",
    retention_90d: "৯০ দিন (এন্টারপ্রাইজ কমপ্লায়েন্স)",
    retention_persistent: "স্থানীয় স্থায়ী (মুছে ফেলা পর্যন্ত)",
    btn_save_guardrails: "গার্ডরেইল পছন্দসমূহ সংরক্ষণ করুন",

    // Tab 5: Data & Privacy
    settings_privacy_title: "তথ্য ও গোপনীয়তা (জিডিপিআর)",
    settings_privacy_desc: "আপনার সম্পূর্ণ অ্যাকাউন্ট তথ্য এক্সপোর্ট করুন অথবা অ্যাকাউন্ট মুছে ফেলুন",
    export_account_title: "সম্পূর্ণ অ্যাকাউন্ট ডেটা ডাউনলোড করুন (JSON)",
    export_account_desc: "আপনার প্রোফাইল রেকর্ড, এপিআই কী সংখ্যা এবং ওয়ার্কস্পেস কনফিগারেশন ডাউনলোড করুন।",
    settings_export_btn: "অ্যাকাউন্ট ডেটা ডাউনলোড করুন",
    export_log_title: "ব্যক্তিগত নিরাপত্তা লগ ডাউনলোড করুন (JSON)",
    export_log_desc: "আপনার সম্পূর্ণ অপরিবর্তনীয় প্রমাণীকরণ ও নিরাপত্তা অডিট ট্রেল ডাউনলোড করুন।",
    btn_export_log: "নিরাপত্তা লগ ডাউনলোড করুন",
    danger_zone_title: "বিপদ অঞ্চল — অ্যাকাউন্ট মুছে ফেলা",
    danger_zone_desc: "আপনার প্রোফাইল, পরিচয়পত্র এবং সংশ্লিষ্ট সকল সেশন স্থায়ীভাবে মুছে ফেলুন।",
    settings_delete_title: "অ্যাকাউন্ট মুছে ফেলুন",
    settings_delete_btn: "অ্যাকাউন্ট স্থায়ীভাবে মুছে ফেলুন",

    // Developer Portal
    dev_title: "ডেভেলপার পোর্টাল",
    dev_sub: "এপিআই কী, প্রোগ্রাম্যাটিক স্ক্যান এন্ডপয়েন্ট, ওয়েবহুক ও অ্যানালিটিক্স",
    dev_tab_keys: "এপিআই কী",
    dev_tab_analytics: "অ্যানালিটিক্স ও কোটা",
    dev_tab_blocks: "ব্লককৃত আক্রমণ",
    dev_tab_webhooks: "ওয়েবহুক",
    dev_tab_docs: "এসডিকে ও ডকস",
    dev_create_key_btn: "নতুন এপিআই কী তৈরি করুন",
    dev_create_key_title: "ডেভেলপার এপিআই কী তৈরি",
    dev_key_name_label: "কী-এর নাম",
    dev_key_type_label: "কী-এর ধরন",
    dev_key_tier_label: "রেট লিমিট টিয়ার",
    dev_key_created_title: "এপিআই কী সফলভাবে তৈরি হয়েছে",
    dev_key_one_time_notice: "এখনই এই কী কপি করে রাখুন। সুরক্ষার স্বার্থে এটি আর কখনোই দেখানো হবে না।",
    dev_revoke_key_btn: "কী বাতিল করুন",
    dev_quota_title: "রেট লিমিট ও কোটা ব্যবহার",
    dev_total_scans: "মোট স্ক্যান",
    dev_total_blocked: "ব্লককৃত আক্রমণ",
    dev_block_rate: "ব্লকের হার",
    dev_avg_latency: "গড় বিলম্ব",
    dev_blocks_title: "রিয়েল-টাইম আক্রমণের তালিকা",
    dev_blocks_filter_all: "সকল মাত্রা",
    dev_blocks_filter_critical: "শুধুমাত্র ক্রিটিক্যাল",
    dev_blocks_filter_high: "শুধুমাত্র হাই",
    dev_blocks_filter_medium: "শুধুমাত্র মিডিয়াম",
    dev_blocks_export_csv: "সিএসভি এক্সপোর্ট (ফর্মুলা-নিরাপদ)",
    dev_unblock_btn: "কী আনব্লক করুন",
    dev_webhooks_title: "আউটবাউন্ড সিকিউরিটি ওয়েবহুক",
    dev_register_webhook_btn: "ওয়েবহুক যুক্ত করুন",
    dev_test_ping_btn: "টেস্ট পিং পাঠান",
    dev_view_deliveries_btn: "ডেলিভারি রেকর্ড দেখুন",
    dev_docs_title: "দ্রুত সংযুক্তি নির্দেশিকা",
    dev_docs_python: "পাইথন এসডিকে",
    dev_docs_js: "জাভাস্ক্রিপ্ট / নোড.জেএস এসডিকে",
    dev_docs_curl: "সি-ইউআরএল রেস্ট এপিআই",
    dev_tab_extension: "ক্রোম এক্সটেনশন (MV3)",
    dev_ext_title: "প্রম্পটগার্ড এআই ব্রাউজার এক্সটেনশন (মেনিফেস্ট V3)",
    dev_ext_subtitle: "চ্যাটজিপিটি, ক্লদ এবং জেমিনির জন্য রিয়েল-টাইম প্রম্পট ইনজেকশন প্রতিরোধ",
    dev_ext_platforms: "সমর্থিত এলএলএম: চ্যাটজিপিটি (chatgpt.com), ক্লদ (claude.ai), গুগল জেমিনি (gemini.google.com)",
    dev_ext_mode_notice: "ডিফল্ট নীতি: সতর্কবার্তা (মনিটর মোড)। অফলাইনে থাকা অবস্থায় ব্যবহারকারীর প্রম্পট ব্লক হবে না।",
    dev_ext_privacy_notice: "গোপনীয়তা নিশ্চয়তা: ব্রাউজার স্টোরেজে কোনো কাঁচা প্রম্পট সংরক্ষিত হয় না। MV3 ন্যূনতম অধিকার মেনে চলে।",
    dev_ext_steps_title: "ইনস্টলেশন নির্দেশিকা (লোড আনপ্যাকড)",
    dev_ext_step1: "১. নিচের বাটন থেকে এক্সটেনশন জিপ ফাইলটি ডাউনলোড করুন অথবা /extension ডিরেক্টরি ব্যবহার করুন।",
    dev_ext_step2: "২. গুগল ক্রোম ব্রাউজারে chrome://extensions ওপেন করুন।",
    dev_ext_step3: "৩. এক্সটেনশন পাতার উপরের ডানদিকের 'ডেভেলপার মোড' টগলটি চালু করুন।",
    dev_ext_step4: "৪. 'Load unpacked' বাটনে ক্লিক করে extension/ ফোল্ডারটি নির্বাচন করুন।",
    dev_ext_download_btn: "এক্সটেনশন ডাউনলোড করুন (.zip)",
    dev_ext_quick_tip: "টিপস: যেকোনো ওয়েবপেজে টেক্সট সিলেক্ট করে রাইট-ক্লিক মেনু থেকে তাৎক্ষণিক স্ক্যান করুন।",
  },
};

/**
 * Returns translation string for key in specified language.
 */
function t(key, lang = null) {
  const activeLang = lang || document.documentElement.lang || "en";
  const dict = PG_I18N[activeLang] || PG_I18N.en;
  return dict[key] !== undefined ? dict[key] : (PG_I18N.en[key] !== undefined ? PG_I18N.en[key] : key);
}

/**
 * Applies translations to all annotated elements in the DOM.
 * Strictly ZERO .innerHTML — exclusively DOM API.
 */
function applyTranslations(lang) {
  const activeLang = lang === "bn" ? "bn" : "en";
  document.documentElement.lang = activeLang;
  const dict = PG_I18N[activeLang] || PG_I18N.en;

  // Text contents
  const textElements = document.querySelectorAll("[data-i18n]");
  for (let i = 0; i < textElements.length; i++) {
    const el = textElements[i];
    const key = el.getAttribute("data-i18n");
    if (key && dict[key] !== undefined) {
      el.textContent = dict[key];
    }
  }

  // Placeholder attributes
  const placeholderElements = document.querySelectorAll("[data-i18n-placeholder]");
  for (let i = 0; i < placeholderElements.length; i++) {
    const el = placeholderElements[i];
    const key = el.getAttribute("data-i18n-placeholder");
    if (key && dict[key] !== undefined) {
      el.setAttribute("placeholder", dict[key]);
    }
  }

  // Aria labels
  const ariaElements = document.querySelectorAll("[data-i18n-aria]");
  for (let i = 0; i < ariaElements.length; i++) {
    const el = ariaElements[i];
    const key = el.getAttribute("data-i18n-aria");
    if (key && dict[key] !== undefined) {
      el.setAttribute("aria-label", dict[key]);
    }
  }

  // Titles
  const titleElements = document.querySelectorAll("[data-i18n-title]");
  for (let i = 0; i < titleElements.length; i++) {
    const el = titleElements[i];
    const key = el.getAttribute("data-i18n-title");
    if (key && dict[key] !== undefined) {
      el.setAttribute("title", dict[key]);
    }
  }

  // Topbar Language button label
  const langBtn = document.getElementById("pgLangToggleBtn");
  if (langBtn) {
    langBtn.textContent = activeLang === "en" ? "বাং" : "EN";
    langBtn.setAttribute("aria-label", activeLang === "en" ? "Switch to Bengali" : "Switch to English");
  }

  // Update Settings Language cards if present
  const enCard = document.getElementById("settings-lang-card-en");
  const bnCard = document.getElementById("settings-lang-card-bn");
  if (enCard && bnCard) {
    if (activeLang === "en") {
      enCard.classList.add("active");
      bnCard.classList.remove("active");
    } else {
      bnCard.classList.add("active");
      enCard.classList.remove("active");
    }
  }
}

/**
 * Global I18n Controller
 */
function setLang(lang) {
  const cleanLang = lang === "bn" ? "bn" : "en";
  localStorage.setItem("pg_lang", cleanLang);
  applyTranslations(cleanLang);

  if (window.dispatchEvent) {
    window.dispatchEvent(new CustomEvent("pg-lang-change", { detail: { lang: cleanLang } }));
  }

  // Asynchronously persist to user profile if logged in
  function getCookieSafe(name) {
    const nameEQ = name + "=";
    const ca = document.cookie.split(";");
    for (let i = 0; i < ca.length; i++) {
      let c = ca[i];
      while (c.charAt(0) === " ") c = c.substring(1, c.length);
      if (c.indexOf(nameEQ) === 0) return decodeURIComponent(c.substring(nameEQ.length, c.length));
    }
    return null;
  }
  const csrf = getCookieSafe("pg_csrf");
  if (csrf) {
    fetch("/api/auth/me", {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrf,
      },
      credentials: "same-origin",
      body: JSON.stringify({ language_preference: cleanLang }),
    }).catch(() => {});
  }
}

function getLang() {
  return localStorage.getItem("pg_lang") || document.documentElement.lang || "en";
}

// Global Export
window.PromptGuardI18n = {
  setLang: setLang,
  getLang: getLang,
  setLocale: setLang,
  getLocale: getLang,
  applyTranslations: applyTranslations,
  t: t,
  dictionaries: PG_I18N,
};

// Backwards-compatible aliases
window.PG_I18N = window.PromptGuardI18n;
