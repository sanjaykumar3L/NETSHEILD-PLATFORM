# Flutter Engine & Plugins
-keep class io.flutter.app.** { *; }
-keep class io.flutter.plugin.** { *; }
-keep class io.flutter.util.** { *; }
-keep class io.flutter.embedding.** { *; }
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod

# Native Application Crypto & Channels
-keep class com.netshield.defense.** { *; }
-keep class com.netshield.defense.crypto.** { *; }
-keep class com.netshield.defense.channels.** { *; }

# Java/Android KeyStore & Cryptographic Providers
-keepclassmembers class * extends java.security.KeyStore { *; }
-keepclassmembers class * extends java.security.Signature { *; }
-keepclassmembers class * extends javax.crypto.Mac { *; }
-keepclassmembers class * extends java.security.MessageDigest { *; }

# Kotlin Coroutines
-keepnames class kotlinx.coroutines.internal.MainDispatcherFactory { *; }
-keepnames class kotlinx.coroutines.CoroutineExceptionHandler { *; }

# Play Core optional dependencies referenced by Flutter engine
-dontwarn com.google.android.play.core.**
