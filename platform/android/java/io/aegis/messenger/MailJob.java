package io.aegis.messenger;

import android.app.job.*;
import android.content.*;
import android.os.Handler;
import android.os.Looper;
import java.io.*;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.HttpsURLConnection;

// The background task has only a signed submission or a pickup capability.
// Decryption and vault activation run when the user unlocks the profile.
public final class MailJob extends JobService {
    private static final int PERIODIC=4101, INITIAL=4102;
    private static final byte[] EMPTY={};
    static String profile(Context c){return new File(c.getFilesDir(),"profile.aegis").getAbsolutePath();}
    static byte[] core(Context c,int op,byte[] data){
        return NativeBridge.enroll(profile(c),EMPTY,op,data);
    }
    static String phase(Context c){return new String(core(c,10,EMPTY),StandardCharsets.US_ASCII);}
    static boolean pending(String s){return "submit".equals(s)||"wait".equals(s)||"ack".equals(s);}
    static void schedule(Context c,boolean kick){
        JobScheduler jobs=c.getSystemService(JobScheduler.class);
        if(!pending(phase(c))){jobs.cancel(PERIODIC);jobs.cancel(INITIAL);return;}
        ComponentName component=new ComponentName(c,MailJob.class);
        if(jobs.getPendingJob(PERIODIC)==null){
            JobInfo j=new JobInfo.Builder(PERIODIC,component).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPeriodic(15*60*1000L).setPersisted(true).build();
            if(jobs.schedule(j)!=JobScheduler.RESULT_SUCCESS)throw new IllegalStateException("mail scheduling");
        }
        if(kick && jobs.getPendingJob(INITIAL)==null){
            jobs.schedule(new JobInfo.Builder(INITIAL,component).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPersisted(true).setMinimumLatency(0).build());
        }
    }
    static void check(Context c) throws IOException {
        // Registration can immediately transition to pickup. Pending pickup waits for the next run.
        for(int i=0;i<2;i++){
            byte[] plan=core(c,11,EMPTY);
            if(plan.length==0)return;
            String operation=new String(plan,StandardCharsets.UTF_8);
            if(!operation.startsWith("/pickup\n")){
                core(c,20,EMPTY);
                if(operation.startsWith("/register\n"))continue;
                return;
            }
            int cut=0;while(cut<plan.length && plan[cut]!='\n')cut++;
            if(cut==plan.length)throw new IOException("mail request");
            String path=new String(plan,0,cut,StandardCharsets.US_ASCII);
            if(!path.equals("/register") && !path.equals("/pickup") && !path.equals("/received"))throw new IOException("mail operation");
            HttpsURLConnection conn=(HttpsURLConnection)new URL("https://register.aega"+path).openConnection();
            try{
                conn.setConnectTimeout(6000);conn.setReadTimeout(6000);conn.setInstanceFollowRedirects(false);
                conn.setUseCaches(false);conn.setRequestMethod("POST");conn.setDoOutput(true);
                int len=plan.length-cut-1;conn.setFixedLengthStreamingMode(len);
                try(OutputStream out=conn.getOutputStream()){out.write(plan,cut+1,len);}
                int code=conn.getResponseCode();if(code!=200 && code!=202)throw new IOException("mail service");
                ByteArrayOutputStream reply=new ByteArrayOutputStream();
                reply.write(plan);reply.write(0);
                try(InputStream in=conn.getInputStream()){
                    byte[] buf=new byte[512];int n;
                    while((n=in.read(buf))!=-1){
                        if(reply.size()-plan.length-1+n>8192)throw new IOException("response size");
                        reply.write(buf,0,n);
                    }
                }
                core(c,12,reply.toByteArray());
                if(!path.equals("/register"))return;
            }finally{conn.disconnect();}
        }
    }
    private final Handler main=new Handler(Looper.getMainLooper());
    private final java.util.Set<JobParameters> running=new java.util.HashSet<>();
    @Override public boolean onStartJob(JobParameters p){
        running.add(p);
        new Thread(()->{
            boolean retry=false;
            try{check(this);}catch(Exception e){retry=true;}
            boolean failed=retry;
            main.post(()->{if(running.remove(p)){jobFinished(p,failed);if(!failed)schedule(this,false);}});
        },"aegis-mail").start();
        return true;
    }
    @Override public boolean onStopJob(JobParameters p){running.remove(p);return true;}
}
