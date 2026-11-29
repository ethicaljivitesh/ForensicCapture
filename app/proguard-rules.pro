# Room / CameraX are consumer-proguard aware. Keep entities for reflection-free Room (generated code).
-keep class com.forensicacademy.forensiccapture.data.** { *; }
-keepattributes *Annotation*
-dontwarn org.jspecify.annotations.**
-dontwarn javax.annotation.**
-dontwarn com.google.errorprone.annotations.**
-keep class androidx.exifinterface.** { *; }
