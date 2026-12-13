# JSch SSHv2 (reflection-based crypto/KEX/cipher classes)
-keep class com.jcraft.jsch.** { *; }
-dontwarn com.jcraft.jsch.**

# NetSentinel OS models, SQLite WAL persistence, NIO/VPN/SOC/VPS engines & ViewModel coordinators
-keep class com.lanwan.sentinel.model.** { *; }
-keep class com.lanwan.sentinel.data.** { *; }
-keep class com.lanwan.sentinel.engine.** { *; }
-keep class com.lanwan.sentinel.ui.MainViewModel {
    public <init>(android.app.Application);
}
-keep class com.lanwan.sentinel.ui.coordinators.** { *; }
-keep class com.lanwan.sentinel.ui.screens.WebViewSessionHolder { *; }
-keepclassmembers class * extends android.database.sqlite.SQLiteOpenHelper {
    <init>(...);
    public void onConfigure(android.database.sqlite.SQLiteDatabase);
    public void onCreate(android.database.sqlite.SQLiteDatabase);
    public void onUpgrade(android.database.sqlite.SQLiteDatabase, int, int);
    public void onOpen(android.database.sqlite.SQLiteDatabase);
}

# kotlinx.serialization generated serializers, companions, singleton objects, and @Serializable classes
-keepattributes *Annotation*, Signature, InnerClasses, EnclosingMethod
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
    *** INSTANCE;
}
-keepclasseswithmembers class com.lanwan.sentinel.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep @kotlinx.serialization.Serializable class * { *; }

# Keep enum values()/valueOf()/entries for JSON serialization and rememberSaveable enum savers
-keepclassmembers enum com.lanwan.sentinel.** {
    public static **[] values();
    public static ** valueOf(java.lang.String);
    public static kotlin.enums.EnumEntries getEntries();
}

# NetSentinel OS v3.1.0 Autonomous AI OS classes, coordinators, deep-link helpers & serializers
-keep class com.lanwan.sentinel.model.AiRepairProposal { *; }
-keep,includedescriptorclasses class com.lanwan.sentinel.model.AiRepairProposal$$serializer { *; }
-keep class com.lanwan.sentinel.model.AiAutoActionRecord { *; }
-keep,includedescriptorclasses class com.lanwan.sentinel.model.AiAutoActionRecord$$serializer { *; }
-keep class com.lanwan.sentinel.model.AiAutonomyRuntimeStatus { *; }
-keep class com.lanwan.sentinel.engine.soc.AiAutonomyOrchestrator { *; }
-keep class com.lanwan.sentinel.engine.soc.AiAutonomyOrchestrator$* { *; }
-keep class com.lanwan.sentinel.engine.soc.AutonomyExecutionSupport { *; }
-keep class com.lanwan.sentinel.ui.coordinators.AutonomyCoordinator { *; }
-keep class com.lanwan.sentinel.ui.coordinators.AutonomyCoordinator$* { *; }
-keep class com.lanwan.sentinel.ui.screens.ConsumerDeepLinkRouter { *; }
-keep class com.lanwan.sentinel.ui.screens.ConsumerUiCompactLabels { *; }
