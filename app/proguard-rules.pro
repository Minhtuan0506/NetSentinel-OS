# JSch SSHv2 (reflection-based crypto/KEX/cipher classes)
-keep class com.jcraft.jsch.** { *; }
-dontwarn com.jcraft.jsch.**

# NetSentinel OS models, persistence & engine data classes
-keep class com.lanwan.sentinel.model.** { *; }
-keep class com.lanwan.sentinel.data.** { *; }
-keep class com.lanwan.sentinel.engine.** { *; }

# kotlinx.serialization generated serializers, companions, and @Serializable classes
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt

-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.lanwan.sentinel.**$$serializer { *; }
-keepclassmembers class com.lanwan.sentinel.** {
    *** Companion;
}
-keepclasseswithmembers class com.lanwan.sentinel.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep @kotlinx.serialization.Serializable class * { *; }

# Keep enum values()/valueOf() for JSON serialization and rememberSaveable enum savers
-keepclassmembers enum com.lanwan.sentinel.** {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}
