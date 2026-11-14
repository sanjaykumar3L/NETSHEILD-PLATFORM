import 'package:flutter/material.dart';
import '../../core/theme/app_theme.dart';
import '../../models/detector_result.dart';

/// DetectorDetailScaffold provides the single, unified structural pattern
/// required across all 3 per-detector detail screens (Section 5).
class DetectorDetailScaffold extends StatelessWidget {
  final String title;
  final DetectorStatus heroStatus;
  final String heroHeadline;
  final String heroSubtext;
  final String? heroFooter;
  final bool isNeutralListeningHero;
  final Widget? actionButton;
  final Widget body;

  const DetectorDetailScaffold({
    super.key,
    required this.title,
    required this.heroStatus,
    required this.heroHeadline,
    required this.heroSubtext,
    this.heroFooter,
    this.isNeutralListeningHero = false,
    this.actionButton,
    required this.body,
  });

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: NetShieldColors.bgBase,
      appBar: AppBar(
        backgroundColor: NetShieldColors.surfaceCard,
        elevation: 0,
        title: Text(
          title,
          style: const TextStyle(
            color: NetShieldColors.textPrimary,
            fontSize: 16,
            fontWeight: FontWeight.w700,
          ),
        ),
        bottom: PreferredSize(
          preferredSize: const Size.fromHeight(1),
          child: Container(color: NetShieldColors.borderNeutral, height: 1),
        ),
      ),
      body: ListView(
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 16),
        children: [
          _buildHeroCard(),
          if (actionButton != null) ...[
            const SizedBox(height: 14),
            actionButton!,
          ],
          const SizedBox(height: 20),
          body,
          const SizedBox(height: 24),
        ],
      ),
    );
  }

  Widget _buildHeroCard() {
    Color bg;
    Color iconColor;
    Color headlineColor;
    Color subtextColor;
    IconData icon;

    // Special rule for PortCanary (§5.3):
    // Neutral "Active/Listening" state per COULD_NOT_RUN neutral tokens when idle
    if (isNeutralListeningHero) {
      bg = NetShieldColors.surfaceCard;
      iconColor = NetShieldColors.textSecondary;
      headlineColor = NetShieldColors.textPrimary;
      subtextColor = NetShieldColors.textSecondary;
      icon = Icons.hearing_rounded;
    } else {
      switch (heroStatus) {
        case DetectorStatus.clear:
          bg = NetShieldColors.trustedHeroBg;
          iconColor = NetShieldColors.trustedHeroIcon;
          headlineColor = NetShieldColors.trustedHeroText;
          subtextColor = const Color(0xFFC7F2D8);
          icon = Icons.check_circle_outline_rounded;
          break;
        case DetectorStatus.likely:
          bg = NetShieldColors.cautionHeroBg;
          iconColor = NetShieldColors.cautionHeroIcon;
          headlineColor = NetShieldColors.cautionHeroText;
          subtextColor = const Color(0xFFFDE68A);
          icon = Icons.warning_amber_rounded;
          break;
        case DetectorStatus.confirmed:
          bg = NetShieldColors.unsafeHeroBg;
          iconColor = NetShieldColors.unsafeIconDark;
          headlineColor = NetShieldColors.unsafeHeroText;
          subtextColor = const Color(0xFFFECACA);
          icon = Icons.error_outline_rounded;
          break;
        case DetectorStatus.couldNotRun:
          bg = NetShieldColors.surfaceCard;
          iconColor = NetShieldColors.couldNotRunText;
          headlineColor = NetShieldColors.textPrimary;
          subtextColor = NetShieldColors.textSecondary;
          icon = Icons.menu_rounded;
          break;
      }
    }

    final isLightBg = (bg == NetShieldColors.surfaceCard);

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(20),
        border: isLightBg ? Border.all(color: NetShieldColors.borderNeutral) : null,
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(icon, color: iconColor, size: 28),
              const SizedBox(width: 14),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      heroHeadline,
                      style: TextStyle(
                        fontSize: 17,
                        fontWeight: FontWeight.w700,
                        color: headlineColor,
                        letterSpacing: -0.2,
                      ),
                    ),
                    const SizedBox(height: 5),
                    Text(
                      heroSubtext,
                      style: TextStyle(
                        fontSize: 13,
                        color: subtextColor,
                        height: 1.4,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          if (heroFooter != null) ...[
            const SizedBox(height: 14),
            Container(
              padding: const EdgeInsets.only(top: 12),
              decoration: BoxDecoration(
                border: Border(
                  top: BorderSide(
                    color: isLightBg
                        ? NetShieldColors.borderNeutral
                        : Colors.white.withValues(alpha: 0.12),
                    width: 1,
                  ),
                ),
              ),
              child: Text(
                heroFooter!,
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w500,
                  color: isLightBg ? NetShieldColors.textMuted : subtextColor,
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}

