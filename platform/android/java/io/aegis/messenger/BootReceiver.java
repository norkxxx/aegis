package io.aegis.messenger;
import android.content.*;
public final class BootReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context c,Intent i){
        DeliveryService.restore(c);
        if(Intent.ACTION_LOCKED_BOOT_COMPLETED.equals(i.getAction()))return;
        ManagementJob.restore(c);
        MailJob.schedule(c,true);
    }
}
