import 'package:flutter/material.dart';
import '../../models/network_device.dart';

class DeviceTile extends StatelessWidget {
  final NetworkDevice device;
  final bool isColliding;
  final VoidCallback? onTap;

  const DeviceTile({
    super.key,
    required this.device,
    this.isColliding = false,
    this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final isAlert = isColliding || device.isRogue;
    final cardBorderColor = isAlert
        ? const Color(0xFFFF1744)
        : (device.isGateway ? const Color(0xFF00E5FF) : const Color(0xFF1E293B));

    return Card(
      color: isAlert ? const Color(0xFF281018) : const Color(0xFF161F30),
      margin: const EdgeInsets.symmetric(vertical: 5.0),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12.0),
        side: BorderSide(color: cardBorderColor, width: isAlert ? 1.5 : 1.0),
      ),
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(12.0),
        child: Padding(
          padding: const EdgeInsets.all(14.0),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (isAlert) ...[
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.symmetric(horizontal: 8.0, vertical: 4.0),
                  margin: const EdgeInsets.only(bottom: 10.0),
                  decoration: BoxDecoration(
                    color: const Color(0xFFFF1744).withValues(alpha: 0.2),
                    borderRadius: BorderRadius.circular(6.0),
                    border: Border.all(color: const Color(0xFFFF1744).withValues(alpha: 0.5)),
                  ),
                  child: const Row(
                    children: [
                      Icon(Icons.dangerous_rounded, size: 16.0, color: Color(0xFFFF1744)),
                      SizedBox(width: 6.0),
                      Expanded(
                        child: Text(
                          'CONFIRMED LIVE ARP SPOOFER / DUPLICATE MAC',
                          style: TextStyle(
                            color: Color(0xFFFF1744),
                            fontSize: 10.5,
                            fontWeight: FontWeight.bold,
                            letterSpacing: 0.5,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
              Row(
                children: [
                  Container(
                    width: 44.0,
                    height: 44.0,
                    decoration: BoxDecoration(
                      color: isAlert
                          ? const Color(0xFFFF1744).withValues(alpha: 0.15)
                          : const Color(0xFF00E5FF).withValues(alpha: 0.12),
                      shape: BoxShape.circle,
                    ),
                    child: Icon(
                      _getDeviceIcon(device),
                      color: isAlert ? const Color(0xFFFF1744) : const Color(0xFF00E5FF),
                      size: 22.0,
                    ),
                  ),
                  const SizedBox(width: 12.0),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Text(
                              device.ip,
                              style: const TextStyle(
                                color: Color(0xFFF8FAFC),
                                fontWeight: FontWeight.bold,
                                fontSize: 14.5,
                                fontFamily: 'monospace',
                              ),
                            ),
                            if (device.isGateway) ...[
                              const SizedBox(width: 8.0),
                              Container(
                                padding: const EdgeInsets.symmetric(horizontal: 6.0, vertical: 2.0),
                                decoration: BoxDecoration(
                                  color: const Color(0xFF00E5FF).withValues(alpha: 0.2),
                                  borderRadius: BorderRadius.circular(6.0),
                                ),
                                child: const Text(
                                  'GATEWAY',
                                  style: TextStyle(
                                    color: Color(0xFF00E5FF),
                                    fontSize: 9.5,
                                    fontWeight: FontWeight.w700,
                                  ),
                                ),
                              ),
                            ],
                          ],
                        ),
                        const SizedBox(height: 3.0),
                        Text(
                          'MAC: ${device.mac.toUpperCase()}',
                          style: const TextStyle(
                            color: Color(0xFF94A3B8),
                            fontSize: 12.0,
                            fontFamily: 'monospace',
                          ),
                        ),
                        Text(
                          device.vendor.isNotEmpty ? device.vendor : 'Unknown Vendor',
                          style: const TextStyle(
                            color: Color(0xFF64748B),
                            fontSize: 11.5,
                          ),
                          overflow: TextOverflow.ellipsis,
                        ),
                      ],
                    ),
                  ),
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.end,
                    children: [
                      Container(
                        width: 8.0,
                        height: 8.0,
                        decoration: BoxDecoration(
                          shape: BoxShape.circle,
                          color: isAlert ? const Color(0xFFFF1744) : const Color(0xFF00E676),
                        ),
                      ),
                      const SizedBox(height: 4.0),
                      Text(
                        isAlert ? 'ROGUE' : 'ONLINE',
                        style: TextStyle(
                          fontSize: 10.0,
                          fontWeight: FontWeight.bold,
                          color: isAlert ? const Color(0xFFFF1744) : const Color(0xFF00E676),
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }

  IconData _getDeviceIcon(NetworkDevice d) {
    if (d.isGateway) return Icons.router_rounded;
    final v = d.vendor.toLowerCase();
    if (v.contains('apple') || v.contains('samsung') || v.contains('google')) {
      return Icons.phone_android_rounded;
    }
    if (v.contains('intel') || v.contains('dell') || v.contains('lenovo') || v.contains('hp')) {
      return Icons.laptop_mac_rounded;
    }
    if (v.contains('raspberry') || v.contains('espressif') || v.contains('arduino')) {
      return Icons.memory_rounded;
    }
    return Icons.devices_other_rounded;
  }
}
