package dev.keylo.keys

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Keylo's alarms, for when the app is in the background or was closed: clear its copy from the
 * clipboard, and lock the vault when the lock time ran out (only while the app runs: otherwise the
 * key is already gone with it). Not exported: only Keylo's own alarms reach it.
 */
class KeyloAlarmReceiver : BroadcastReceiver() {
  override fun onReceive(context: Context, intent: Intent) {
    when (intent.action) {
      KeyloKeysModule.ACTION_CLEAR_CLIPBOARD -> {
        val mine = context.getSharedPreferences("keylo-keys", Context.MODE_PRIVATE).getLong("copiedAt", 0L)
        KeyloKeysModule.clearClipboard(context, mine)
      }
      KeyloKeysModule.ACTION_LOCK -> KeyloKeysModule.lockFromAlarm()
    }
  }
}
