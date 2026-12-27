package app.walsoup.easypan

import android.content.Context

/** Tiny SharedPreferences store, read by both the activity and the service. */
object EasyPanPrefs {
    const val THEME_SYSTEM = "system"
    const val THEME_LIGHT = "light"
    const val THEME_DARK = "dark"

    private const val FILE = "easypan"
    private const val KEY_THEME = "theme"
    private const val KEY_AUTO_RECONNECT = "auto_reconnect"
    private const val KEY_DETAILED_NOTIFICATION = "detailed_notification"
    private const val KEY_LAST_MAC = "last_mac"
    private const val KEY_AVOID_QUIC = "avoid_quic"
    private const val KEY_APP_SAVER = "app_saver"

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    fun getTheme(ctx: Context): String =
        prefs(ctx).getString(KEY_THEME, THEME_SYSTEM) ?: THEME_SYSTEM

    fun setTheme(ctx: Context, value: String) {
        prefs(ctx).edit().putString(KEY_THEME, value).apply()
    }

    fun autoReconnect(ctx: Context): Boolean =
        prefs(ctx).getBoolean(KEY_AUTO_RECONNECT, true)

    fun setAutoReconnect(ctx: Context, value: Boolean) {
        prefs(ctx).edit().putBoolean(KEY_AUTO_RECONNECT, value).apply()
    }

    fun detailedNotification(ctx: Context): Boolean =
        prefs(ctx).getBoolean(KEY_DETAILED_NOTIFICATION, true)

    fun setDetailedNotification(ctx: Context, value: Boolean) {
        prefs(ctx).edit().putBoolean(KEY_DETAILED_NOTIFICATION, value).apply()
    }

    fun avoidQuic(ctx: Context): Boolean =
        prefs(ctx).getBoolean(KEY_AVOID_QUIC, true)

    fun setAvoidQuic(ctx: Context, value: Boolean) {
        prefs(ctx).edit().putBoolean(KEY_AVOID_QUIC, value).apply()
    }

    fun appSaver(ctx: Context): Boolean =
        prefs(ctx).getBoolean(KEY_APP_SAVER, false)

    fun setAppSaver(ctx: Context, value: Boolean) {
        prefs(ctx).edit().putBoolean(KEY_APP_SAVER, value).apply()
    }

    fun lastMac(ctx: Context): String? = prefs(ctx).getString(KEY_LAST_MAC, null)

    fun setLastMac(ctx: Context, mac: String) {
        prefs(ctx).edit().putString(KEY_LAST_MAC, mac).apply()
    }
}
