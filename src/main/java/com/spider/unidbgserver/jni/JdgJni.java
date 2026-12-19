package com.spider.unidbgserver.jni;

import com.github.unidbg.linux.android.dvm.*;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;

import net.dongliu.apk.parser.bean.CertificateMeta;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collection;

/**
 * libjdg.so (JDGuard) 的 JNI 环境模拟。
 * 仅用于 jdgs 初始化与生成，不依赖 APK 安装。
 */
public class JdgJni extends AbstractJni {

    private static final String PKG = "com.jingdong.app.mall";
    private static final String ANDROID_ID = "75461e77ae2b5cf4";
    private static final String BUILD_MODEL = "PMS110";
    private static final String BUILD_BRAND = "OnePlus";
    private static final String BUILD_MANUFACTURER = "OnePlus";
    private static final String BUILD_DEVICE = "OP64F1L1";
    private static final String BUILD_FINGERPRINT = "OnePlus/PMS110/OP64F1L1:17/CP2A.260605.016/C.3c80b51-15263ca-15263c9:user/release-keys";
    private static final String BUILD_RELEASE = "17";

    private static final byte[] JINGDONG_RSA = readResource("/JINGDONG.RSA");
    private static final CertificateMeta CERT_META = parseCertificateMeta(JINGDONG_RSA);

    private final VM vmRef;
    private final String apkPath;
    private final File assetsDir;
    private final File rootDir;

    public JdgJni(VM vm, String apkPath, File assetsDir, File rootDir) {
        this.vmRef = vm;
        this.apkPath = apkPath;
        this.assetsDir = assetsDir;
        this.rootDir = rootDir;
    }

    private File real(File f) {
        String p = f.getPath();
        String rp = rootDir.getPath();
        if (p.startsWith(rp)) return f;
        return new File(rootDir, p.startsWith("/") ? p.substring(1) : p);
    }

    @Override
    public DvmObject<?> callStaticObjectMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        switch (signature) {
            case "com/jd/security/jdguard/core/Bridge->getAppContext()Landroid/content/Context;":
                return vm.resolveClass("android/content/Context").newObject(null);
            case "com/jd/security/jdguard/core/Bridge->getAppKey()Ljava/lang/String;":
                return new StringObject(vm, "cd3827ae-a3cb-44f6-a229-b908f9db67aa");
            case "com/jd/security/jdguard/core/Bridge->getJDGVN()Ljava/lang/String;":
                return new StringObject(vm, "3.6.6");
            case "com/jd/security/jdguard/core/Bridge->getPicName()Ljava/lang/String;":
                return new StringObject(vm, "cd3827ae-a3cb-44f6-a229-b908f9db67aa.jdg.jpg");
            case "com/jd/security/jdguard/core/Bridge->getSecName()Ljava/lang/String;":
                return new StringObject(vm, "cd3827ae-a3cb-44f6-a229-b908f9db67aa.jdg.xbt");
            case "com/jd/security/jdguard/core/Bridge->androidId()Ljava/lang/String;":
                return new StringObject(vm, ANDROID_ID);
            case "com/jd/security/jdguard/core/Bridge->privacyAgreed()Ljava/lang/String;":
                return new StringObject(vm, "1");
            case "com/jd/security/jdguard/core/Bridge->getBizNum(Ljava/lang/String;)Ljava/lang/String;":
                return new StringObject(vm, "");
            case "android/provider/Settings$Secure->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;": {
                String key = ((StringObject) vaList.getObjectArg(1)).getValue();
                if ("android_id".equals(key)) {
                    return new StringObject(vm, ANDROID_ID);
                }
                return new StringObject(vm, "");
            }
            case "android/provider/Settings$System->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;":
                return new StringObject(vm, "");
        }
        return super.callStaticObjectMethodV(vm, dvmClass, signature, vaList);
    }

    @Override
    public DvmObject<?> callObjectMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        switch (signature) {
            case "android/content/Context->getPackageManager()Landroid/content/pm/PackageManager;":
                return vm.resolveClass("android/content/pm/PackageManager").newObject(null);
            case "android/content/Context->getPackageName()Ljava/lang/String;":
            case "android/app/Application->getPackageName()Ljava/lang/String;":
            case "android/content/ContextWrapper->getPackageName()Ljava/lang/String;":
                return new StringObject(vm, PKG);
            case "android/content/pm/PackageManager->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;":
                return vm.resolveClass("android/content/pm/PackageInfo").newObject(null);
            case "android/content/Context->getPackageCodePath()Ljava/lang/String;":
            case "android/content/Context->getPackageResourcePath()Ljava/lang/String;":
                return new StringObject(vm, apkPath);
            case "android/content/Context->getDataDir()Ljava/io/File;":
                return vm.resolveClass("java/io/File").newObject(new File("/data/data/" + PKG));
            case "android/content/Context->getFilesDir()Ljava/io/File;":
            case "android/app/Application->getFilesDir()Ljava/io/File;":
                return vm.resolveClass("java/io/File").newObject(new File("/data/data/" + PKG + "/files"));
            case "android/content/Context->getCacheDir()Ljava/io/File;":
                return vm.resolveClass("java/io/File").newObject(new File("/data/data/" + PKG + "/cache"));
            case "android/content/Context->getContentResolver()Landroid/content/ContentResolver;":
            case "android/app/Application->getContentResolver()Landroid/content/ContentResolver;":
                return vm.resolveClass("android/content/ContentResolver").newObject(null);
            case "android/content/Context->getAssets()Landroid/content/res/AssetManager;":
            case "android/app/Application->getAssets()Landroid/content/res/AssetManager;":
                return vm.resolveClass("android/content/res/AssetManager").newObject(assetsDir);
            case "android/content/Context->getApplicationContext()Landroid/content/Context;":
                return vm.resolveClass("android/content/Context").newObject(null);
            case "android/content/res/AssetManager->open(Ljava/lang/String;)Ljava/io/InputStream;":
            case "android/content/res/AssetManager->open(Ljava/lang/String;I)Ljava/io/InputStream;": {
                String name = ((StringObject) vaList.getObjectArg(0)).getValue();
                File f = new File(assetsDir, name);
                if (!f.exists()) {
                    return null;
                }
                try {
                    return vm.resolveClass("java/io/InputStream").newObject(new FileInputStream(f));
                } catch (FileNotFoundException e) {
                    throw new IllegalStateException(e);
                }
            }
            case "android/content/res/AssetManager->list(Ljava/lang/String;)[Ljava/lang/String;": {
                String name = ((StringObject) vaList.getObjectArg(0)).getValue();
                File dir = name.isEmpty() ? assetsDir : new File(assetsDir, name);
                String[] list = dir.list();
                if (list == null) return null;
                DvmObject<?>[] arr = new DvmObject<?>[list.length];
                for (int i = 0; i < list.length; i++) arr[i] = new StringObject(vm, list[i]);
                return new ArrayObject(arr);
            }
            case "java/io/File->getPath()Ljava/lang/String;":
            case "java/io/File->toString()Ljava/lang/String;":
                return new StringObject(vm, ((File) dvmObject.getValue()).getPath());
            case "java/io/File->getName()Ljava/lang/String;":
                return new StringObject(vm, ((File) dvmObject.getValue()).getName());
            case "java/io/File->getParent()Ljava/lang/String;":
                return new StringObject(vm, ((File) dvmObject.getValue()).getParent());
            case "java/io/File->getParentFile()Ljava/io/File;": {
                File p = ((File) dvmObject.getValue()).getParentFile();
                return p == null ? null : vm.resolveClass("java/io/File").newObject(p);
            }
            case "java/io/File->getAbsoluteFile()Ljava/io/File;":
                return vm.resolveClass("java/io/File").newObject(dvmObject.getValue());
        }
        return super.callObjectMethodV(vm, dvmObject, signature, vaList);
    }

    @Override
    public boolean callBooleanMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        if (dvmObject.getValue() instanceof File) {
            File f = real((File) dvmObject.getValue());
            switch (signature) {
                case "java/io/File->exists()Z":
                    return f.exists();
                case "java/io/File->mkdirs()Z":
                    return f.mkdirs();
                case "java/io/File->mkdir()Z":
                    return f.mkdir();
                case "java/io/File->isDirectory()Z":
                    return f.isDirectory();
                case "java/io/File->isFile()Z":
                    return f.isFile();
                case "java/io/File->delete()Z":
                    return f.delete();
                case "java/io/File->createNewFile()Z": {
                    try {
                        return f.createNewFile();
                    } catch (IOException e) {
                        throw new IllegalStateException(e);
                    }
                }
            }
        }
        return super.callBooleanMethodV(vm, dvmObject, signature, vaList);
    }

    @Override
    public long callLongMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        if (dvmObject.getValue() instanceof File && "java/io/File->length()J".equals(signature)) {
            return real((File) dvmObject.getValue()).length();
        }
        return super.callLongMethodV(vm, dvmObject, signature, vaList);
    }

    @Override
    public DvmObject<?> getObjectField(BaseVM vm, DvmObject<?> dvmObject, DvmField field) {
        String sig = field.getDvmClass().getClassName() + "->" + field.getFieldName() + ":" + field.getFieldType();
        if ("android/content/pm/PackageInfo->versionName:Ljava/lang/String;".equals(sig)) {
            return new StringObject(vm, "16.2.85");
        }
        if ("android/content/pm/PackageInfo->packageName:Ljava/lang/String;".equals(sig)) {
            return new StringObject(vm, PKG);
        }
        if ("android/content/pm/PackageInfo->signatures:[Landroid/content/pm/Signature;".equals(sig)) {
            DvmObject<?> signature = new com.github.unidbg.linux.android.dvm.api.Signature((VM) vm, CERT_META);
            return new ArrayObject(new DvmObject<?>[]{signature});
        }
        return super.getObjectField(vm, dvmObject, field);
    }

    @Override
    public DvmObject<?> getStaticObjectField(BaseVM vm, DvmClass dvmClass, DvmField field) {
        String sig = dvmClass.getName() + "->" + field.getFieldName() + ":" + field.getFieldType();
        switch (sig) {
            case "android/os/Build->MODEL:Ljava/lang/String;":
                return new StringObject(vm, BUILD_MODEL);
            case "android/os/Build->BRAND:Ljava/lang/String;":
                return new StringObject(vm, BUILD_BRAND);
            case "android/os/Build->MANUFACTURER:Ljava/lang/String;":
                return new StringObject(vm, BUILD_MANUFACTURER);
            case "android/os/Build->DEVICE:Ljava/lang/String;":
                return new StringObject(vm, BUILD_DEVICE);
            case "android/os/Build->FINGERPRINT:Ljava/lang/String;":
                return new StringObject(vm, BUILD_FINGERPRINT);
            case "android/os/Build$VERSION->RELEASE:Ljava/lang/String;":
                return new StringObject(vm, BUILD_RELEASE);
        }
        return super.getStaticObjectField(vm, dvmClass, field);
    }

    private static byte[] readResource(String name) {
        try (InputStream in = JdgJni.class.getResourceAsStream(name)) {
            if (in == null) {
                throw new IllegalStateException("Missing resource: " + name);
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static CertificateMeta parseCertificateMeta(byte[] pkcs7) {
        try {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            Collection<? extends Certificate> certificates = factory.generateCertificates(new ByteArrayInputStream(pkcs7));
            X509Certificate x509 = (X509Certificate) certificates.iterator().next();
            return new CertificateMeta("SHA256withRSA", "1.2.840.113549.1.1.11",
                    x509.getNotBefore(), x509.getNotAfter(), x509.getEncoded(), "", "");
        } catch (CertificateException e) {
            throw new IllegalStateException(e);
        }
    }
}
