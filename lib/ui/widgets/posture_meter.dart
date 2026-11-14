import 'dart:math' as math;
import 'package:flutter/material.dart';

class PostureMeter extends StatelessWidget {
  final int score;
  final int activeThreatCount;
  final double size;
  final bool animated;

  const PostureMeter({
    super.key,
    required this.score,
    this.activeThreatCount = 0,
    this.size = 180.0,
    this.animated = true,
  });

  @override
  Widget build(BuildContext context) {
    final statusColor = _getStatusColor(score);
    final statusText = _getStatusText(score);
    final normalized = (score.clamp(0, 100)) / 100.0;

    return SizedBox(
      width: size,
      height: size,
      child: Stack(
        alignment: Alignment.center,
        children: [
          // Background track
          CustomPaint(
            size: Size(size, size),
            painter: _TrackPainter(),
          ),
          // Sweep progress arc
          if (animated)
            TweenAnimationBuilder<double>(
              tween: Tween<double>(begin: 0.0, end: normalized),
              duration: const Duration(milliseconds: 800),
              curve: Curves.easeOutCubic,
              builder: (context, value, _) {
                return CustomPaint(
                  size: Size(size, size),
                  painter: _ProgressPainter(progress: value, color: statusColor),
                );
              },
            )
          else
            CustomPaint(
              size: Size(size, size),
              painter: _ProgressPainter(progress: normalized, color: statusColor),
            ),
          // Center content
          Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                '$score%',
                style: TextStyle(
                  fontSize: size * 0.22,
                  fontWeight: FontWeight.bold,
                  color: statusColor,
                  fontFamily: 'monospace',
                ),
              ),
              const SizedBox(height: 2.0),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8.0, vertical: 2.0),
                decoration: BoxDecoration(
                  color: statusColor.withValues(alpha: 0.15),
                  borderRadius: BorderRadius.circular(8.0),
                  border: Border.all(color: statusColor.withValues(alpha: 0.5)),
                ),
                child: Text(
                  statusText,
                  style: TextStyle(
                    fontSize: size * 0.065,
                    fontWeight: FontWeight.w700,
                    color: statusColor,
                    letterSpacing: 0.8,
                  ),
                ),
              ),
              if (activeThreatCount > 0) ...[
                const SizedBox(height: 4.0),
                Text(
                  '$activeThreatCount Active Alert${activeThreatCount == 1 ? '' : 's'}',
                  style: TextStyle(
                    fontSize: size * 0.06,
                    color: const Color(0xFFFF1744),
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ],
            ],
          ),
        ],
      ),
    );
  }

  Color _getStatusColor(int s) {
    if (s >= 90) return const Color(0xFF00E676); // Emerald Green
    if (s >= 60) return const Color(0xFFFFB300); // Amber
    return const Color(0xFFFF1744); // Crimson Red
  }

  String _getStatusText(int s) {
    if (s >= 90) return 'SECURE';
    if (s >= 60) return 'ELEVATED';
    return 'CRITICAL';
  }
}

class _TrackPainter extends CustomPainter {
  @override
  void paint(Canvas canvas, Size size) {
    final strokeWidth = size.width * 0.08;
    final center = Offset(size.width / 2, size.height / 2);
    final radius = (size.width - strokeWidth) / 2;

    final paint = Paint()
      ..color = const Color(0xFF1E293B)
      ..style = PaintingStyle.stroke
      ..strokeWidth = strokeWidth;

    canvas.drawCircle(center, radius, paint);
  }

  @override
  bool shouldRepaint(covariant CustomPainter oldDelegate) => false;
}

class _ProgressPainter extends CustomPainter {
  final double progress;
  final Color color;

  _ProgressPainter({required this.progress, required this.color});

  @override
  void paint(Canvas canvas, Size size) {
    if (progress <= 0) return;
    final strokeWidth = size.width * 0.08;
    final center = Offset(size.width / 2, size.height / 2);
    final radius = (size.width - strokeWidth) / 2;

    final paint = Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round
      ..strokeWidth = strokeWidth;

    const startAngle = -math.pi / 2;
    final sweepAngle = 2 * math.pi * progress;

    canvas.drawArc(
      Rect.fromCircle(center: center, radius: radius),
      startAngle,
      sweepAngle,
      false,
      paint,
    );
  }

  @override
  bool shouldRepaint(covariant _ProgressPainter oldDelegate) {
    return oldDelegate.progress != progress || oldDelegate.color != color;
  }
}
