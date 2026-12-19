package com.spider.unidbgserver.service.impl;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.spider.unidbgserver.service.JdgsService;
import com.spider.unidbgserver.vm.JDVm;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;

@Service
public class JdgsServiceImpl implements JdgsService {

    private static final String EID = "eidA8d898120ccs5n8OrU3T/TOW2Sw/5z/MSlZ/DrOVzB+ewC3YggP/O2do6zJIX0fwsyFNFUiw+16meCWS8SAIwCnzI30zPDk+KPnTFI0IqDK5bwCln";
    private static final String X_VALUE = "-§§-§§-§§-§§-§§-§§-§§-";
    private static final String UUID_VALUE = "cd3827ae-a3cb-44f6-a229-b908f9db67aa";
    private static final String F_VALUE = "";

    @Autowired
    @Qualifier("jdgVm")
    JDVm jdgVm;

    @Override
    public synchronized String getJdgs(String uri) {
        AndroidEmulator emulator = jdgVm.getEmulator();
        VM vm = jdgVm.getVm();
        DvmClass bridge = vm.resolveClass("com/jd/security/jdguard/core/Bridge");
        DvmObject<?>[] arr = new DvmObject<?>[7];
        arr[0] = new ByteArray(vm, uri.getBytes());
        arr[1] = new StringObject(vm, X_VALUE);
        arr[2] = new StringObject(vm, EID);
        arr[3] = new StringObject(vm, "1.0");
        arr[4] = new StringObject(vm, UUID_VALUE);
        arr[5] = new StringObject(vm, F_VALUE);
        arr[6] = null;
        DvmObject<?> ret = bridge.callStaticJniMethodObject(emulator, "main(I[Ljava/lang/Object;)[Ljava/lang/Object;", 101, new ArrayObject(arr));
        if (ret instanceof ArrayObject) {
            DvmObject<?>[] vals = ((ArrayObject) ret).getValue();
            if (vals.length > 0 && vals[0] != null) {
                return String.valueOf(vals[0].getValue());
            }
        }
        throw new IllegalStateException("jdgs generate failed");
    }
}
