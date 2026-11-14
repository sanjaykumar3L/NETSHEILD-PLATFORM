import 'package:flutter/material.dart';
import 'netshield_colors.dart';

export 'netshield_colors.dart';

/// Backward-compatible AppColors mapped to the canonical Option A design tokens.
class AppColors {
  AppColors._();

  // Core Theme Palette
  static const Color obsidianBackground = NetShieldColors.bgBase;
  static const Color slateSurface = NetShieldColors.surfaceCard;
  static const Color slateSurfaceVariant = Color(0xFFF1F2F4);
  static const Color slateBorder = NetShieldColors.borderNeutral;

  // Neon Cyber Accents
  static const Color cyanAccent = NetShieldColors.accentTeal;
  static const Color purpleAccent = Color(0xFF6366F1);

  // Security Posture Indicators
  static const Color secureEmerald = NetShieldColors.trustedText;
  static const Color warningAmber = NetShieldColors.cautionText;
  static const Color criticalRed = NetShieldColors.unsafeText;
  static const Color highOrange = NetShieldColors.unsafeText;

  // Typography
  static const Color textPrimary = NetShieldColors.textPrimary;
  static const Color textSecondary = NetShieldColors.textSecondary;
  static const Color textMuted = NetShieldColors.textMuted;

  // Translucent Overlays
  static const Color cyanGlow = Color(0x1A4FD1C5);
  static const Color emeraldGlow = Color(0x1A15A866);
  static const Color amberGlow = Color(0x1AB8860B);
  static const Color redGlow = Color(0x1AFF4136);
}

/// AppTheme defines the Option A ("Trustworthy") theme for NetShield.
class AppTheme {
  AppTheme._();

  static ThemeData get trustworthyTheme {
    const colorScheme = ColorScheme(
      brightness: Brightness.light,
      primary: NetShieldColors.textPrimary,
      onPrimary: Colors.white,
      primaryContainer: Color(0xFFE2E8F0),
      onPrimaryContainer: NetShieldColors.textPrimary,
      secondary: NetShieldColors.accentTeal,
      onSecondary: NetShieldColors.textPrimary,
      secondaryContainer: Color(0xFFE6FFFA),
      onSecondaryContainer: Color(0xFF234E52),
      tertiary: NetShieldColors.trustedText,
      onTertiary: Colors.white,
      error: NetShieldColors.unsafeText,
      onError: Colors.white,
      errorContainer: Color(0xFFFFEBEA),
      onErrorContainer: NetShieldColors.unsafeText,
      surface: NetShieldColors.surfaceCard,
      onSurface: NetShieldColors.textPrimary,
      surfaceContainerHighest: Color(0xFFF1F2F4),
      onSurfaceVariant: NetShieldColors.textSecondary,
      outline: NetShieldColors.borderNeutral,
      outlineVariant: Color(0xFFE2E8F0),
      shadow: NetShieldColors.surfaceCardShadow,
      scrim: Colors.black54,
      inverseSurface: NetShieldColors.textPrimary,
      onInverseSurface: Colors.white,
      inversePrimary: NetShieldColors.accentTeal,
    );

    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.light,
      colorScheme: colorScheme,
      scaffoldBackgroundColor: NetShieldColors.bgBase,
      canvasColor: NetShieldColors.bgBase,
      cardColor: NetShieldColors.surfaceCard,
      dividerColor: NetShieldColors.borderNeutral,

      // App Bar Theme
      appBarTheme: const AppBarTheme(
        backgroundColor: NetShieldColors.surfaceCard,
        foregroundColor: NetShieldColors.textPrimary,
        elevation: 0,
        scrolledUnderElevation: 0,
        centerTitle: false,
        titleTextStyle: TextStyle(
          color: NetShieldColors.textPrimary,
          fontSize: 16,
          fontWeight: FontWeight.w700,
          letterSpacing: 0,
        ),
        iconTheme: IconThemeData(
          color: NetShieldColors.textPrimary,
          size: 22,
        ),
      ),

      // Card Theme
      cardTheme: CardThemeData(
        color: NetShieldColors.surfaceCard,
        elevation: 0,
        margin: EdgeInsets.zero,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: const BorderSide(color: NetShieldColors.borderNeutral, width: 1),
        ),
      ),

      // Navigation Bar Theme (Phase 1, Section 3.1)
      navigationBarTheme: NavigationBarThemeData(
        backgroundColor: NetShieldColors.surfaceCard,
        elevation: 0,
        height: 64,
        indicatorColor: Colors.transparent,
        labelTextStyle: WidgetStateProperty.resolveWith((states) {
          if (states.contains(WidgetState.selected)) {
            return const TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w600,
              color: NetShieldColors.textPrimary,
            );
          }
          return const TextStyle(
            fontSize: 12,
            fontWeight: FontWeight.w500,
            color: NetShieldColors.textMuted,
          );
        }),
        iconTheme: WidgetStateProperty.resolveWith((states) {
          if (states.contains(WidgetState.selected)) {
            return const IconThemeData(
              color: NetShieldColors.textPrimary,
              size: 24,
            );
          }
          return const IconThemeData(
            color: NetShieldColors.textMuted,
            size: 24,
          );
        }),
      ),
    );
  }

  // Alias darkTheme to trustworthyTheme for backward-compatibility with tests/invocations
  static ThemeData get darkTheme => trustworthyTheme;
  static ThemeData get lightTheme => trustworthyTheme;
}
