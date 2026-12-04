package io.aegis.qa;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.os.Bundle;
import java.io.*;
import java.lang.reflect.Method;

/** Disposable emulator fixture. Refuses to replace an existing Aegis vault. */
public final class ManagementInstrumentation extends Instrumentation {
    @Override public void onCreate(Bundle args) { super.onCreate(args); start(); }
    private byte[] asset(String name) throws Exception {
        try(InputStream in=getContext().getAssets().open(name);ByteArrayOutputStream out=new ByteArrayOutputStream()) {
            byte[] buf=new byte[4096]; int n;
            while((n=in.read(buf))!=-1) out.write(buf,0,n);
            return out.toByteArray();
        }
    }
    private Method method(Context target,String type,String name,Class<?>... params) throws Exception {
        Class<?> c=Class.forName("io.aegis.messenger."+type,true,target.getClassLoader());
        Method m=c.getDeclaredMethod(name,params);m.setAccessible(true);return m;
    }
    @Override public void onStart() {
        Bundle result=new Bundle();
        try {
            Context target=getTargetContext();
            File profile=new File(target.getFilesDir(),"profile.aegis");
            if(!profile.createNewFile()) throw new IllegalStateException("test requires a fresh installation");
            try(FileOutputStream file=new FileOutputStream(profile)) {file.write(asset("profile"));file.getFD().sync();}
            byte[] pub=(byte[])method(target,"ManagementKey","publicKey").invoke(null);
            method(target,"ManagementKey","setup",String.class,byte[].class,byte[].class,byte[].class,byte[].class)
                .invoke(null,profile.getAbsolutePath(),asset("pin"),pub,asset("admin.pub"),asset("route"));
            method(target,"ManagementJob","schedule",Context.class).invoke(null,target);
            result.putString("result","management enrollment complete");
            finish(Activity.RESULT_OK,result);
        } catch(Throwable e) {
            StringWriter message=new StringWriter();e.printStackTrace(new PrintWriter(message));
            result.putString("failure",message.toString());
            finish(Activity.RESULT_CANCELED,result);
        }
    }
}
