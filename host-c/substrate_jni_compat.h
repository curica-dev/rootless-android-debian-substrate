#ifndef SUBSTRATE_JNI_COMPAT_H
#define SUBSTRATE_JNI_COMPAT_H

#if defined(__has_include)
#if __has_include(<jni.h>)
#include <jni.h>
#define SUBSTRATE_HAVE_SYSTEM_JNI 1
#endif
#endif

#ifndef SUBSTRATE_HAVE_SYSTEM_JNI
#include <stddef.h>
#include <stdint.h>

typedef uint8_t  jboolean;
typedef int8_t   jbyte;
typedef uint16_t jchar;
typedef int16_t  jshort;
typedef int32_t  jint;
typedef int64_t  jlong;
typedef float    jfloat;
typedef double   jdouble;
typedef jint     jsize;

typedef void *jobject;
typedef jobject jclass;
typedef jobject jstring;
typedef jobject jarray;
typedef jarray jbyteArray;

#define JNI_FALSE 0
#define JNI_TRUE  1
#define JNI_COMMIT 1
#define JNI_ABORT  2

#define JNIEXPORT __attribute__((visibility("default")))
#define JNICALL

struct JNINativeInterface_;
typedef const struct JNINativeInterface_ *JNIEnv;

struct JNINativeInterface_ {
    void *reserved0;
    void *reserved1;
    void *reserved2;
    void *reserved3;
    void *pad0[165]; /* slots 4..168 */
    const char *(JNICALL *GetStringUTFChars)(JNIEnv *env, jstring str, jboolean *isCopy);       /* 169 */
    void        (JNICALL *ReleaseStringUTFChars)(JNIEnv *env, jstring str, const char *chars); /* 170 */
    jsize       (JNICALL *GetArrayLength)(JNIEnv *env, jarray array);                          /* 171 */
    void *pad1[4];   /* slots 172..175 */
    jbyteArray  (JNICALL *NewByteArray)(JNIEnv *env, jsize len);                               /* 176 */
    void *pad2[7];   /* slots 177..183 */
    jbyte      *(JNICALL *GetByteArrayElements)(JNIEnv *env, jbyteArray array, jboolean *isCopy); /* 184 */
    void *pad3[7];   /* slots 185..191 */
    void        (JNICALL *ReleaseByteArrayElements)(JNIEnv *env, jbyteArray array, jbyte *elems, jint mode); /* 192 */
    void *pad4[15];  /* slots 193..207 */
    void        (JNICALL *SetByteArrayRegion)(JNIEnv *env, jbyteArray array, jsize start, jsize len, const jbyte *buf); /* 208 */
};

_Static_assert(offsetof(struct JNINativeInterface_, GetStringUTFChars)        == 169U * sizeof(void *), "JNI slot 169");
_Static_assert(offsetof(struct JNINativeInterface_, ReleaseStringUTFChars)    == 170U * sizeof(void *), "JNI slot 170");
_Static_assert(offsetof(struct JNINativeInterface_, GetArrayLength)           == 171U * sizeof(void *), "JNI slot 171");
_Static_assert(offsetof(struct JNINativeInterface_, NewByteArray)             == 176U * sizeof(void *), "JNI slot 176");
_Static_assert(offsetof(struct JNINativeInterface_, GetByteArrayElements)     == 184U * sizeof(void *), "JNI slot 184");
_Static_assert(offsetof(struct JNINativeInterface_, ReleaseByteArrayElements) == 192U * sizeof(void *), "JNI slot 192");
_Static_assert(offsetof(struct JNINativeInterface_, SetByteArrayRegion)       == 208U * sizeof(void *), "JNI slot 208");
#endif /* SUBSTRATE_HAVE_SYSTEM_JNI */

#endif /* SUBSTRATE_JNI_COMPAT_H */
