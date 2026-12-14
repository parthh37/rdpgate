# Release builds don't minify today. If R8 is turned on, keep the JNI entry
# points: librdpgate_android.so binds to these methods by name.
-keep class com.rdpgate.android.Native { *; }
