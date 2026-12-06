package com.netshield.defense.ui

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.netshield.defense.MainActivity
import com.netshield.defense.disconnect.EmergencyDisconnectManager

/**
 * ThreatAlertActivity implements the full-screen alert dialog surface
 * strictly styled in the "Option A" alert palette (Section 1.4 & Section 4.1).
 */
class ThreatAlertActivity : Activity() {

    private fun openWifiSettings() {
        val result = EmergencyDisconnectManager.disconnectWifi(this)
        val message = result["message"] ?: result["error"]
        android.widget.Toast.makeText(this, message.toString(), android.widget.Toast.LENGTH_LONG).show()
        finish()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Lock screen and wake-up display flags (Directive Phase 4 C9 / Spec §5)
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
        } else {
            @Suppress("DEPRECATION")
            window.addFlags(
                android.view.WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or
                android.view.WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON or
                android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON or
                android.view.WindowManager.LayoutParams.FLAG_DISMISS_KEYGUARD
            )
        }
        setFinishOnTouchOutside(false)

        val shouldDisconnect = intent.getBooleanExtra("ACTION_DISCONNECT", false)
        if (shouldDisconnect) {
            openWifiSettings()
            return
        }

        val rawTitle = intent.getStringExtra("EXTRA_TITLE") ?: "SECURITY INTRUSION DETECTED"
        val rawMessage = intent.getStringExtra("EXTRA_MESSAGE") ?: "An active attack was detected on your Wi-Fi network."
        val source = intent.getStringExtra("EXTRA_SOURCE") ?: ""
        val threatType = intent.getStringExtra("EXTRA_THREAT_TYPE") ?: "CONFIRMED_THREAT"

        // Option A Canonical Alert Tokens (§1.4)
        val alertBg = Color.parseColor("#2B0E0E")
        val alertIconCircle = Color.parseColor("#4A1414")
        val alertIconStroke = Color.parseColor("#FF6B5E")
        val alertLabel = Color.parseColor("#FF8A7F")
        val alertBodyText = Color.parseColor("#E8B7B2")
        val alertEvidenceCardBg = Color.parseColor("#3A1212")
        val alertEvidenceLabel = Color.parseColor("#C98E88")
        val alertEvidenceText = Color.parseColor("#F2D6D2")
        val alertButtonPrimaryBg = Color.parseColor("#FF4136")
        val alertButtonSecondaryBg = Color.parseColor("#4A1414")
        val alertButtonSecondaryText = Color.parseColor("#FFD9D4")
        val alertButtonTertiaryText = Color.parseColor("#C98E88")

        val density = resources.displayMetrics.density
        fun dp(value: Int): Int = (value * density).toInt()

        // Root container
        val rootLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(alertBg)
            setPadding(dp(24), dp(32), dp(24), dp(24))
            gravity = Gravity.CENTER_HORIZONTAL
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        }

        val scrollView = ScrollView(this).apply {
            isFillViewport = true
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1.0f
            )
        }

        val contentLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
        }

        // 1. 64px circular icon badge (§4.1)
        val iconBadge = FrameLayout(this).apply {
            val bgDrawable = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(alertIconCircle)
                setStroke(dp(2), alertIconStroke)
            }
            background = bgDrawable
            layoutParams = LinearLayout.LayoutParams(dp(64), dp(64)).apply {
                bottomMargin = dp(18)
            }
        }

        val iconView = ImageView(this).apply {
            setImageResource(android.R.drawable.stat_notify_error)
            setColorFilter(alertIconStroke)
            layoutParams = FrameLayout.LayoutParams(dp(32), dp(32), Gravity.CENTER)
        }
        iconBadge.addView(iconView)
        contentLayout.addView(iconBadge)

        // 2. Eyebrow label (§4.1)
        val eyebrow = TextView(this).apply {
            text = "ACTIVE THREAT DETECTED"
            textSize = 11f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(alertLabel)
            letterSpacing = 0.1f
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
        }
        contentLayout.addView(eyebrow)

        // 3. Headline (§4.1)
        val headline = TextView(this).apply {
            text = rawTitle
            textSize = 21f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(12) }
        }
        contentLayout.addView(headline)

        // 4. Body paragraph explaining threat per detector type (§4.1)
        val bodyExplanation = when {
            threatType.contains("ARP") ->
                "Another device on this local network is actively intercepting your internet traffic by poisoning the gateway ARP routing cache. Passwords and unencrypted traffic are at risk."
            threatType.contains("BADSSL") || threatType.contains("TLS") || threatType.contains("MITM") ->
                "A transparent proxy or rogue Certificate Authority on this Wi-Fi is attempting to intercept and decrypt your secure HTTPS connections."
            threatType.contains("CANARY") ->
                "An unauthorized system on the local network is conducting hostile port scanning and reconnaissance probes against this phone."
            threatType.contains("DEAUTH") ->
                "Repeated 802.11 network deauthentication disruptions observed. An attacker may be attempting to force you onto an evil twin rogue access point."
            else ->
                "An active intrusion pattern has been confirmed on this network by NetShield real-time defense sentries."
        }

        val bodyView = TextView(this).apply {
            text = bodyExplanation
            textSize = 14f
            setTextColor(alertBodyText)
            setLineSpacing(0f, 1.35f)
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(20) }
        }
        contentLayout.addView(bodyView)

        // 5. Evidence card (§4.1)
        val evidenceCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val cardBg = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(10).toFloat()
                setColor(alertEvidenceCardBg)
            }
            background = cardBg
            setPadding(dp(14), dp(12), dp(14), dp(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(24) }
        }

        val evidenceLabel = TextView(this).apply {
            text = "FORENSIC EVIDENCE"
            textSize = 10f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(alertEvidenceLabel)
            letterSpacing = 0.08f
        }
        evidenceCard.addView(evidenceLabel)

        val evidenceText = TextView(this).apply {
            val ev = if (source.isNotEmpty()) "$rawMessage\nSource: $source" else rawMessage
            text = "[$threatType] $ev"
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextColor(alertEvidenceText)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(4) }
        }
        evidenceCard.addView(evidenceText)
        contentLayout.addView(evidenceCard)

        scrollView.addView(contentLayout)
        rootLayout.addView(scrollView)

        // 6. Action buttons (§4.1)
        // Primary button: Open Wi-Fi settings to disconnect (H8)
        val primaryBtn = Button(this).apply {
            text = "Open Wi-Fi settings to disconnect"
            textSize = 15f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            isAllCaps = false
            background = GradientDrawable().apply {
                cornerRadius = dp(12).toFloat()
                setColor(alertButtonPrimaryBg)
            }
            setOnClickListener {
                openWifiSettings()
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(48)
            ).apply { bottomMargin = dp(10) }
        }
        rootLayout.addView(primaryBtn)

        // Secondary button: Open NetShield
        val secondaryBtn = Button(this).apply {
            text = "Open NetShield"
            textSize = 14f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(alertButtonSecondaryText)
            isAllCaps = false
            background = GradientDrawable().apply {
                cornerRadius = dp(12).toFloat()
                setColor(alertButtonSecondaryBg)
            }
            setOnClickListener {
                val openIntent = Intent(this@ThreatAlertActivity, MainActivity::class.java).apply {
                    flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                }
                startActivity(openIntent)
                finish()
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(48)
            ).apply { bottomMargin = dp(6) }
        }
        rootLayout.addView(secondaryBtn)

        // Tertiary button: Dismiss
        val dismissBtn = TextView(this).apply {
            text = "Dismiss"
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(alertButtonTertiaryText)
            gravity = Gravity.CENTER
            setPadding(dp(12), dp(10), dp(12), dp(10))
            setOnClickListener {
                finish()
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        rootLayout.addView(dismissBtn)

        setContentView(rootLayout)
    }
}
