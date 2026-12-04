package io.aegis.messenger;

import android.app.job.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.*;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicReference;

public final class ManagementJob extends JobService {
    private static final String RELAY="io.aegis.mail";
    private static final int PERIODIC=4051, IMMEDIATE=4052;

    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final Handler main=new Handler(Looper.getMainLooper());
    private final HashMap<Integer,Task> tasks=new HashMap<>();
    private static final class Task { volatile boolean stopped; }
    static void restore(Context context) {
        JobScheduler scheduler=context.getSystemService(JobScheduler.class);
        if(scheduler.getPendingJob(PERIODIC)!=null)return;
        String vault=new File(context.getFilesDir(),"profile.aegis").getAbsolutePath();
        try { ManagementKey.endpoint(vault); }
        catch(IllegalStateException unavailable){return;}
        schedule(context);
    }
    static void schedule(Context context) {
        JobScheduler scheduler=context.getSystemService(JobScheduler.class);
        ComponentName service=new ComponentName(context,ManagementJob.class);
        JobInfo regular=new JobInfo.Builder(PERIODIC,service).setPeriodic(15*60*1000L).setPersisted(true).build();
        JobInfo now=new JobInfo.Builder(IMMEDIATE,service).setMinimumLatency(0).setOverrideDeadline(1000).build();
        if(scheduler.schedule(regular)!=JobScheduler.RESULT_SUCCESS || scheduler.schedule(now)!=JobScheduler.RESULT_SUCCESS)
            throw new IllegalStateException("scheduler");
    }
    private int exchange(Task task,String vault,boolean ack) throws Exception {
        if(task.stopped) throw new InterruptedException();
        int uid=android.os.Process.myUid();
        String[] endpoint=ManagementKey.endpoint(vault);
        AtomicReference<byte[]> challenge=new AtomicReference<>();
        Binder callback=new Binder() {
            @Override protected boolean onTransact(int code,Parcel in,Parcel out,int flags) throws RemoteException {
                if(code!=FIRST_CALL_TRANSACTION || getCallingUid()!=uid || task.stopped) throw new SecurityException();
                byte[] q=in.createByteArray();
                if(q==null || q.length>128 || !challenge.compareAndSet(null,q)) throw new IllegalArgumentException();
                byte[] response=ManagementKey.request(vault,q,ack);
                out.writeNoException();out.writeByteArray(response);return true;
            }
        };
        Bundle params=new Bundle();
        params.putString("host",endpoint[0]);params.putString("port",endpoint[1]);
        params.putByteArray("pem",endpoint[2].getBytes(StandardCharsets.US_ASCII));params.putBinder("client",callback);
        Bundle result=getContentResolver().call(Uri.parse("content://"+getPackageName()+".management"),"exchange",null,params);
        byte[] response=result==null ? null : result.getByteArray("response");
        if(task.stopped || response==null || response.length>8192 || challenge.get()==null) throw new IllegalStateException();
        return ManagementKey.complete(vault,challenge.get(),response,ack);
    }
    @Override public boolean onStartJob(JobParameters p) {
        Task task=new Task();
        tasks.put(p.getJobId(),task);
        worker.execute(()->{
            boolean retry=false;
            try {
                String vault=new File(getFilesDir(),"profile.aegis").getAbsolutePath();
                boolean ack=NativeBridge.blocked(vault);
                if(exchange(task,vault,ack)==1) exchange(task,vault,true);
            } catch(Exception e) { retry=true; }
            final boolean again=retry;
            main.post(()->{if(tasks.get(p.getJobId())==task){tasks.remove(p.getJobId());jobFinished(p,again);}});
        });
        return true;
    }
    @Override public boolean onStopJob(JobParameters p) {
        Task t=tasks.remove(p.getJobId()); if(t!=null)t.stopped=true;return true;
    }
    @Override public void onDestroy() {
        for(Task t:tasks.values()) t.stopped=true;
        tasks.clear();worker.shutdownNow();super.onDestroy();
    }
}
