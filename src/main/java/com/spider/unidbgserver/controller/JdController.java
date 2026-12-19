package com.spider.unidbgserver.controller;

import cn.hutool.core.util.StrUtil;
import cn.hutool.json.JSONUtil;
import com.spider.unidbgserver.service.JdService;
import com.spider.unidbgserver.service.JdgsService;
import com.spider.unidbgserver.utils.R;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class JdController {

    @Autowired
    JdService jdService;

    @Autowired
    JdgsService jdgsService;

    @RequestMapping("/jdgs")
    public R getJdgs(String uri) {
        if (StrUtil.isEmpty(uri)) {
            return R.fail(-1, "参数异常！");
        }
        try {
            String jdgs = jdgsService.getJdgs(uri);
            return R.success("成功！", jdgs);
        } catch (Exception e) {
            return R.fail(-1, "生成失败：" + e.getMessage());
        }
    }

    @RequestMapping("/sign")
    public R getSign(String functionId, String body) {
        if (StrUtil.isEmpty(functionId) || StrUtil.isEmpty(body)) {
            return R.fail(-1, "参数异常！");
        }
        try {
            JSONUtil.parseObj(body);
        } catch (Exception e) {
            return R.fail(-1, "body参数异常！");
        }
        String uuid = StrUtil.uuid();
        String sign = jdService.getSign(functionId, uuid, body);
        String res = "client=android&clientVersion=16.2.85" + "&uuid=" + uuid + "&" + sign;
        return R.success("成功！", res);
    }

}
