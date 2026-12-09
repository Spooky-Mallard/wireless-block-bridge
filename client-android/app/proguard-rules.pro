# Preserve JNI native methods and bridge class names
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}

-keep class com.spookymallard.wblk.nativecore.** { *; }
-keep class com.spookymallard.wblk.MainActivity { *; }
-keep class com.spookymallard.wblk.provider.WblkDocumentsProvider { *; }
-keep class com.spookymallard.wblk.service.WblkMountService { *; }

-dontwarn java.lang.invoke.StringConcatFactory
-dontwarn kotlin.jvm.functions.**
