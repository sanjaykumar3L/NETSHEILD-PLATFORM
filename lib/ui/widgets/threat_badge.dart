import 'package:flutter/material.dart';
import '../../core/constants/security_constants.dart';

class ThreatBadge extends StatelessWidget {
  final String severity;
  final bool showIcon;
  final double fontSize;
  final EdgeInsets padding;

  const ThreatBadge({
    super.key,
    required this.severity,
    this.showIcon = true,
    this.fontSize = 11.0,
    this.padding = const EdgeInsets.symmetric(horizontal: 8.0, vertical: 4.0),
  });

  @override
  Widget build(BuildContext context) {
    final color = _getSeverityColor(severity);
    final icon = _getSeverityIcon(severity);

    return Container(
      padding: padding,
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.15),
        borderRadius: BorderRadius.circular(12.0),
        border: Border.all(color: color.withValues(alpha: 0.6), width: 1.0),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (showIcon) ...[
            Icon(icon, size: fontSize + 3, color: color),
            const SizedBox(width: 4.0),
          ],
          Text(
            severity.toUpperCase(),
            style: TextStyle(
              color: color,
              fontSize: fontSize,
              fontWeight: FontWeight.w700,
              letterSpacing: 1.1,
            ),
          ),
        ],
      ),
    );
  }

  Color _getSeverityColor(String sev) {
    switch (sev.toUpperCase()) {
      case SecurityConstants.severityCritical:
        return const Color(0xFFFF1744); // Crimson
      case SecurityConstants.severityHigh:
        return const Color(0xFFFF5252); // Coral Red
      case SecurityConstants.severityMedium:
        return const Color(0xFFFFB300); // Amber
      case SecurityConstants.severityLow:
        return const Color(0xFF00E5FF); // Cyan
      case SecurityConstants.severityInfo:
      default:
        return const Color(0xFF94A3B8); // Slate
    }
  }

  IconData _getSeverityIcon(String sev) {
    switch (sev.toUpperCase()) {
      case SecurityConstants.severityCritical:
        return Icons.gpp_bad_rounded;
      case SecurityConstants.severityHigh:
        return Icons.warning_amber_rounded;
      case SecurityConstants.severityMedium:
        return Icons.report_problem_outlined;
      case SecurityConstants.severityLow:
        return Icons.info_outline_rounded;
      case SecurityConstants.severityInfo:
      default:
        return Icons.shield_outlined;
    }
  }
}
