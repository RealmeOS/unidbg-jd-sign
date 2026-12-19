package com.spider.unidbgserver.configuration;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.memory.Memory;
import com.spider.unidbgserver.jni.JdgJni;
import com.spider.unidbgserver.vm.JDVm;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import unicorn.Arm64Const;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * libjdg.so（JDGuard）模拟环境：初始化 + jdgs 生成所需补丁。
 */
@Configuration
public class JDGConfiguration {

    public static final String PKG_NAME = "com.jingdong.app.mall";
    public static final String RUNTIME_ROOT = "/tmp/jdg_runtime_root";
    public static final String APK_LOGICAL_PATH = "/tmp/jdg_runtime/base.apk";

    private static final String ASSET_APPKEY = "jdjdg-appkey.txt";
    private static final String ASSET_PIC = "cd3827ae-a3cb-44f6-a229-b908f9db67aa.jdg.jpg";
    private static final String ASSET_SEC = "cd3827ae-a3cb-44f6-a229-b908f9db67aa.jdg.xbt";

    @Value("${jdg.so.path:/root/jd/libjdg.so}")
    public String jdgSoPath;

    @Bean(name = "jdgVm")
    public JDVm jdgVm() throws Exception {
        File rootDir = new File(RUNTIME_ROOT);
        File assetsDir = new File(rootDir, "tmp/jdg_runtime/assets");
        assetsDir.mkdirs();
        File apk = new File(rootDir, APK_LOGICAL_PATH.substring(1));
        apk.getParentFile().mkdirs();

        writeResource("/jdg/" + ASSET_APPKEY, new File(assetsDir, ASSET_APPKEY));
        writeResource("/jdg/" + ASSET_PIC, new File(assetsDir, ASSET_PIC));
        writeResource("/jdg/" + ASSET_SEC, new File(assetsDir, ASSET_SEC));
        buildMinimalApk(apk, assetsDir);

        new File(rootDir, "data/data/" + PKG_NAME + "/files/.jdg").mkdirs();
        new File(rootDir, "data/data/" + PKG_NAME + "/.jdg").mkdirs();

        AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit()
                .setProcessName(PKG_NAME)
                .setRootDir(rootDir)
                .build();
        Memory memory = emulator.getMemory();
        memory.setLibraryResolver(new AndroidResolver(23));
        VM vm = emulator.createDalvikVM();
        vm.setJni(new JdgJni(vm, APK_LOGICAL_PATH, assetsDir, rootDir));
        vm.addNotFoundClass("java/lang/string");
        DalvikModule dm = vm.loadLibrary(new File(jdgSoPath), false);
        Module module = emulator.getMemory().findModule("libjdg.so");
        final long base = module.base;

        // unidbg 不会自动执行 .init_array，手动按顺序调用全局构造函数
        long[] initAddrs = {0x96d00, 0x96efc, 0xa0898, 0xbdae8, 0xcfe18, 0xd5e3c, 0xd87c8, 0xd914c, 0xf1dbc, 0xf4810, 0x1488d4};
        for (long a : initAddrs) {
            emulator.eFunc(base + a);
        }
        dm.callJNI_OnLoad(emulator);

        // 反模拟器检测：把 uname().release 从 "1.0.0-unidbg" 改为真实内核版本
        emulator.getBackend().hook_add_new(new CodeHook() {
            @Override
            public void hook(Backend backend, long address, int size, Object user) {
                try {
                    if (address - base == 0xe0c80) {
                        long sp = backend.reg_read(Arm64Const.UC_ARM64_REG_SP).longValue();
                        long buf = sp + 8;
                        byte[] rel = "6.1.57-android14-11-g1f2e3d4c5b6a".getBytes();
                        backend.mem_write(buf + 130, rel);
                        backend.mem_write(buf + 130 + rel.length, new byte[]{0});
                    }
                } catch (Throwable ignored) {
                }
            }

            @Override
            public void onAttach(UnHook unHook) {
            }

            @Override
            public void detach() {
            }
        }, base + 0xe0c80, base + 0xe0c84, null);

        // unidbg 0.9.7 的文件 mmap 不读取文件内容，这里在 mmap 返回后手动填充
        emulator.getBackend().hook_add_new(new CodeHook() {
            @Override
            public void hook(Backend backend, long address, int size, Object user) {
                try {
                    if (address - base == 0xc0cb8) {
                        long addr = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
                        long len = backend.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();
                        long offset = backend.reg_read(Arm64Const.UC_ARM64_REG_X5).longValue();
                        if (addr != -1L) {
                            try (RandomAccessFile raf = new RandomAccessFile(apk, "r")) {
                                raf.seek(offset);
                                byte[] data = new byte[(int) len];
                                raf.readFully(data);
                                backend.mem_write(addr, data);
                            }
                        }
                    }
                } catch (Throwable ignored) {
                }
            }

            @Override
            public void onAttach(UnHook unHook) {
            }

            @Override
            public void detach() {
            }
        }, base + 0xc0cb8, base + 0xc0cbc, null);

        DvmClass bridge = vm.resolveClass("com/jd/security/jdguard/core/Bridge");

        // 103 "0"
        DvmObject<?>[] a0 = new DvmObject<?>[1];
        a0[0] = new StringObject(vm, "0");
        bridge.callStaticJniMethodObject(emulator, "main(I[Ljava/lang/Object;)[Ljava/lang/Object;", 103, new ArrayObject(a0));

        // 103 "1"
        DvmObject<?>[] a1 = new DvmObject<?>[2];
        a1[0] = new StringObject(vm, "1");
        a1[1] = null;
        DvmObject<?> r1 = bridge.callStaticJniMethodObject(emulator, "main(I[Ljava/lang/Object;)[Ljava/lang/Object;", 103, new ArrayObject(a1));
        int err = -1;
        if (r1 instanceof ArrayObject) {
            DvmObject<?>[] vals = ((ArrayObject) r1).getValue();
            if (vals.length > 0 && vals[0] != null && vals[0].getValue() instanceof Integer) {
                err = (Integer) vals[0].getValue();
            }
        }
        if (err != 0) {
            throw new IllegalStateException("libjdg init failed: errno=" + err);
        }

        JDVm jdVm = new JDVm();
        jdVm.setEmulator(emulator);
        jdVm.setVm(vm);
        return jdVm;
    }

    private static void writeResource(String name, File target) throws IOException {
        try (InputStream in = JDGConfiguration.class.getResourceAsStream(name)) {
            if (in == null) {
                throw new IllegalStateException("Missing resource: " + name);
            }
            try (FileOutputStream out = new FileOutputStream(target)) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                }
            }
        }
    }

    private static void buildMinimalApk(File apk, File assetsDir) throws IOException {
        String[] names = {ASSET_APPKEY, ASSET_PIC, ASSET_SEC};
        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(apk))) {
            for (String name : names) {
                zos.putNextEntry(new ZipEntry("assets/" + name));
                try (FileInputStream in = new FileInputStream(new File(assetsDir, name))) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        zos.write(buf, 0, n);
                    }
                }
                zos.closeEntry();
            }
            zos.putNextEntry(new ZipEntry("AndroidManifest.xml"));
            zos.closeEntry();
        }
    }
}
