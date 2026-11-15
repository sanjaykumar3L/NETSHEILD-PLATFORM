package com.netshield.defense.firewall

import java.net.InetAddress

/**
 * Matches destinations against directly connected network prefixes.
 * Callers must supply routes from the current Wi-Fi network and exclude
 * gateways, DNS services and the device's own addresses where appropriate.
 */
data class NetworkPrefix(val address: InetAddress, val prefixLength: Int) {
    init {
        require(prefixLength in 1..(address.address.size * 8))
    }

    fun contains(destination: InetAddress): Boolean {
        val prefixBytes = address.address
        val destinationBytes = destination.address
        if (prefixBytes.size != destinationBytes.size) return false

        val fullBytes = prefixLength / 8
        for (index in 0 until fullBytes) {
            if (prefixBytes[index] != destinationBytes[index]) return false
        }
        val remainingBits = prefixLength % 8
        if (remainingBits == 0) return true

        val mask = (0xff shl (8 - remainingBits)) and 0xff
        return (prefixBytes[fullBytes].toInt() and mask) ==
            (destinationBytes[fullBytes].toInt() and mask)
    }
}
