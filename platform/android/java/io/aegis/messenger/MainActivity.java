package io.aegis.messenger;

import android.app.Activity;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;
import android.content.Context;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.io.IOException;
import java.util.Arrays;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Handler;
import android.os.Looper;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

public final class MainActivity extends Activity {
    private static final int BG = Color.rgb(7, 17, 13);
    private static final int PANEL = Color.rgb(16, 30, 23);
    private static final int TEXT = Color.rgb(220, 247, 234);
    private static final int MUTED = Color.rgb(159, 180, 165);
    private static final int GREEN = Color.rgb(194,239,81);
    private static final int DANGER = Color.rgb(255, 113, 128);

    private LinearLayout root;
    private File vault;
    private final Handler timer = new Handler(Looper.getMainLooper());
    private ConversationScreen chat;
    private android.net.wifi.WifiManager.MulticastLock lan;
    private void releaseLan(){if(lan!=null){if(lan.isHeld())lan.release();lan=null;}}
    private boolean unlocking;
    private int generation;
    private boolean opened, visible, waiting, checking;
    private final java.util.concurrent.ExecutorService worker=java.util.concurrent.Executors.newSingleThreadExecutor();
    private TextView waitStatus;
    private final Runnable poll=()->checkMail(false);

    @Override protected void onCreate(Bundle state){
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        vault=new File(getFilesDir(),"profile.aegis");
        ManagementJob.restore(this);
        MailJob.schedule(this,false);
        DeliveryService.restore(this);welcome();
        if(android.os.Build.VERSION.SDK_INT>=33 && checkSelfPermission("android.permission.POST_NOTIFICATIONS")!=PackageManager.PERMISSION_GRANTED
                && !getPreferences(MODE_PRIVATE).getBoolean("asked-notifications",false)){
            getPreferences(MODE_PRIVATE).edit().putBoolean("asked-notifications",true).apply();
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"},44);
        }
    }
    @Override protected void onResume(){
        super.onResume();visible=true;
        if(waiting && !checking)checkMail(false);
    }
    private Runnable microphoneAction;
    void withMicrophone(Runnable action){
        if(checkSelfPermission(android.Manifest.permission.RECORD_AUDIO)==PackageManager.PERMISSION_GRANTED){action.run();return;}
        microphoneAction=action;
        requestPermissions(new String[]{android.Manifest.permission.RECORD_AUDIO},45);
    }
    @Override public void onRequestPermissionsResult(int code,String[] permissions,int[] results){
        super.onRequestPermissionsResult(code,permissions,results);
        if(code!=45)return;
        Runnable action=microphoneAction;microphoneAction=null;
        if(action==null||!opened)return;
        if(results.length>0 && results[0]==PackageManager.PERMISSION_GRANTED)action.run();
        else notice("Для разговора разрешите доступ к микрофону в настройках Aegis.");
    }
    @Override protected void onStop(){
        microphoneAction=null;
        if(opened)welcome();
        super.onStop();
    }
    @Override protected void onPause(){
        if(microphoneAction!=null){super.onPause();return;}
        visible=false;timer.removeCallbacksAndMessages(null);
        if(opened)welcome();
        super.onPause();
    }
    @Override protected void onDestroy(){timer.removeCallbacksAndMessages(null);worker.shutdown();super.onDestroy();}
    private void notice(String s){new AlertDialog.Builder(this).setMessage(s).setPositiveButton("OK",null).show();}
    private Button action(String name,Runnable task){Button b=button(name);root.addView(b);b.setOnClickListener(v->task.run());return b;}
    private void welcome(){
        ++generation;if(chat!=null){chat.close();chat=null;} if(opened){releaseLan();worker.execute(()->MailJob.core(this,22,new byte[0]));} opened=false;waiting=false;timer.removeCallbacksAndMessages(null);
        page();
        if(NativeBridge.blocked(vault.getAbsolutePath())){
            root.addView(text("Профиль заблокирован. Обратитесь к администратору.",18,DANGER));return;
        }
        String phase=MailJob.phase(this);
        if(phase.equals("active")||phase.equals("ack")||phase.equals("ready")){showUnlock();return;}
        if(phase.equals("rename")){registration(false);notice("Имя уже занято. Введите другое имя и прежний PIN.");return;}
        if(MailJob.pending(phase)){waitingPage();return;}
        root.addView(text("Aegis",30,TEXT));
        action("Войти",()->{
            if(vault.isFile())legacy();
            else notice("Сначала зарегистрируйте это устройство.");
        });
        action("Регистрация",()->registration(false));
    }
    private void legacy(){
        page();root.addView(text("Вход",25,TEXT));
        action("Войти по PIN",this::showUnlock);
        action("Проверить ответ",()->registration(true));
        action("Войти с файлом сертификата",()->legacyImport());
        action("Назад",this::welcome);
    }
    private byte[] importPin; private byte[] importCert;
    private void legacyImport(){
        page();EditText pin=pinField();
        action("Выбрать сертификат",()->{importPin=digits(pin);pick(11);});
        action("Назад",this::welcome);
    }
    private void pick(int code){
        startActivityForResult(Intent.createChooser(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*")
            .addCategory(Intent.CATEGORY_OPENABLE),code==11?"Сертификат установки":"Доверенный admin.pub"),code);
    }
    @Override protected void onActivityResult(int code,int result,Intent data){
        super.onActivityResult(code,result,data);
        if(code!=11 && code!=13)return;
        try{
            if(result!=RESULT_OK || data==null || importPin==null)throw new IOException();
            java.io.ByteArrayOutputStream out=new java.io.ByteArrayOutputStream();
            try(InputStream in=getContentResolver().openInputStream(data.getData())){
                byte[] buf=new byte[512];int n;
                while((n=in.read(buf))!=-1){if(out.size()+n>8192)throw new IOException();out.write(buf,0,n);}
            }
            if(code==11){importCert=out.toByteArray();pick(13);return;}
            NativeBridge.enroll(vault.getAbsolutePath(),importPin,2,out.toByteArray());
            NativeBridge.enroll(vault.getAbsolutePath(),importPin,5,importCert);showUnlock();
        }catch(Exception e){welcome();notice("Проверьте PIN и выбранные файлы.");}
        if(importPin!=null)Arrays.fill(importPin,(byte)0);importPin=null;importCert=null;
    }
    private EditText field(String hint,int type){
        EditText box=new EditText(this);box.setSingleLine(true);box.setHint(hint);box.setInputType(type);
        box.setTextColor(TEXT);box.setHintTextColor(MUTED);box.setSaveEnabled(false);
        box.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);root.addView(box);return box;
    }
    private EditText pinField(){
        EditText pin=field("PIN из 4 или 6 цифр",InputType.TYPE_CLASS_NUMBER|InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        pin.setFilters(new InputFilter[]{new InputFilter.LengthFilter(6)});return pin;
    }
    private byte[] digits(EditText v){
        Editable e=v.getText();byte[] b=new byte[e.length()];
        for(int i=0;i<b.length;i++)b[i]=(byte)e.charAt(i);e.clear();return b;
    }
    private void registration(boolean retry){
        waiting=false;page();root.addView(text(retry?"Проверить ответ":"Регистрация",25,TEXT));
        EditText name=retry?null:field("Имя",InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_CAP_WORDS);
        EditText pin=pinField();
        Button submit=button(retry?"Проверить ответ":"Зарегистрироваться");root.addView(submit);
        submit.setOnClickListener(v->{
            String alias=name==null?"":name.getText().toString().trim();
            if(name!=null && (alias.isEmpty()||alias.getBytes(StandardCharsets.UTF_8).length>64)){name.setError("Введите имя длиной до 64 байт");return;}
            byte[] secret=digits(pin);if(secret.length!=4 && secret.length!=6){Arrays.fill(secret,(byte)0);pin.setError("4 или 6 цифр");return;}
            submit.setEnabled(false);
            worker.execute(()->{
                boolean ok=false;
                try{NativeBridge.enroll(vault.getAbsolutePath(),secret,9,alias.getBytes(StandardCharsets.UTF_8));
                    MailJob.schedule(this,true);ok=true;
                }catch(RuntimeException ignored){}finally{Arrays.fill(secret,(byte)0);}
                final boolean success=ok;
                runOnUiThread(()->{if(isDestroyed())return;
                    if(success){waitingPage();checkMail(false);}
                    else{submit.setEnabled(true);notice("Не удалось подготовить заявку. Проверьте имя и PIN.");}});
            });
        });action("Назад",this::welcome);
    }
    private void waitingPage(){
        waiting=true;page();root.addView(text("Ожидание сертификата",25,TEXT));
        waitStatus=text("Когда администратор ответит, для входа понадобится только PIN.",16,MUTED);root.addView(waitStatus);
        action("Проверить ответ",()->checkMail(true));
    }
    private void checkMail(boolean manual){
        if(checking||!waiting||!visible)return;
        checking=true;timer.removeCallbacks(poll);
        if(manual)waitStatus.setText("Проверяем ответ…");
        worker.execute(()->{
            String problem=null;
            try{MailJob.check(this);MailJob.schedule(this,false);}
            catch(Exception e){
                String detail=e.getMessage();
                if(detail!=null && detail.startsWith("GitHub · ")) problem=detail;
                else if(detail!=null && detail.matches("GitHub HTTP [0-9]{3}")) problem=detail+". Не удалось проверить ответ.";
                else if("GitHub connection failed".equals(detail)) problem="Нет связи с api.github.com. Aegis повторит попытку.";
                else problem="Не удалось проверить регистрацию. Заявка сохранена для повтора.";
            }
            final String failure=problem;
            runOnUiThread(()->{
                checking=false;if(isDestroyed()||!visible||!waiting)return;
                if(MailJob.phase(this).equals("ready")||MailJob.phase(this).equals("rename")){welcome();return;}
                waitStatus.setText(failure==null?"Заявка отправлена. Ожидаем ответ администратора.":failure);
                timer.postDelayed(poll,failure==null?15000:30000);
            });
        });
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private TextView text(String value, int size, int color) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setPadding(0, dp(7), 0, dp(7));
        return view;
    }

    private Button button(String value) {
        Button view = new Button(this);
        view.setText(value);
        view.setTextColor(BG);
        android.graphics.drawable.GradientDrawable surface=new android.graphics.drawable.GradientDrawable();surface.setColor(GREEN);surface.setCornerRadius(dp(3));view.setBackground(surface);
        view.setAllCaps(false);
        view.setMinHeight(dp(52));
        return view;
    }

    private LinearLayout page() {
        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(24), dp(28), dp(24), dp(24));
        root.setBackgroundColor(BG);
        TextView brand=text("▰  AEGIS  / p2p",22,GREEN);brand.setTypeface(Typeface.MONOSPACE,Typeface.BOLD);root.addView(brand);
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.addView(root, new ScrollView.LayoutParams(-1, -2));
        setContentView(scroll);safeInsets(scroll);
        return root;
    }

    private void showUnlock(){
        waiting=false;opened=false;page();root.addView(text("Вход в Aegis",29,TEXT));
        EditText pin=pinField();Button enter=button("Войти");root.addView(enter);
        View spacer=new View(this);root.addView(spacer,new LinearLayout.LayoutParams(1,0,1));
        TextView progressLabel=text("Дешифрация - подождите",15,GREEN);root.addView(progressLabel);
        android.widget.ProgressBar bar=new android.widget.ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);
        bar.setIndeterminate(true);bar.setIndeterminateTintList(android.content.res.ColorStateList.valueOf(GREEN));root.addView(bar,-1,dp(7));
        progressLabel.setVisibility(View.GONE);bar.setVisibility(View.GONE);
        enter.setOnClickListener(v->{
            if(unlocking)return;
            if(android.os.Build.VERSION.SDK_INT>=37 && checkSelfPermission("android.permission.ACCESS_LOCAL_NETWORK")!=PackageManager.PERMISSION_GRANTED){
                requestPermissions(new String[]{"android.permission.ACCESS_LOCAL_NETWORK"},43);return;
            }
            if(pin.length()!=4&&pin.length()!=6){pin.setError("Введите 4 или 6 цифр");return;}
            unlocking=true;pin.setEnabled(false);enter.setEnabled(false);hideKeyboard(pin);
            progressLabel.setVisibility(View.VISIBLE);bar.setVisibility(View.VISIBLE);byte[] secret=digits(pin);
            worker.execute(()->{
                String[] result=null;String error="Проверьте PIN";
                try{result=NativeBridge.unlock(vault.getAbsolutePath(),secret);
                    if(result.length>0 && "primary".equals(result[0])) NativeBridge.enroll(vault.getAbsolutePath(),secret,21,DeliveryService.directory(this).getBytes(StandardCharsets.UTF_8));
                }
                catch(RuntimeException fail){result=null;if("history unavailable".equals(fail.getMessage()))error="Не удалось открыть сохранённую историю профиля";else if("access revoked".equals(fail.getMessage()))error="Доступ отозван администратором";else if("access check required".equals(fail.getMessage()))error="Подключитесь к сети для проверки сертификата";}finally{Arrays.fill(secret,(byte)0);}
                final String[] state=result;final String reason=error;
                runOnUiThread(()->{
                    unlocking=false;pin.setEnabled(true);enter.setEnabled(true);progressLabel.setVisibility(View.GONE);bar.setVisibility(View.GONE);
                    if(isDestroyed()||!visible){if(state!=null)MailJob.core(this,22,new byte[0]);return;}
                    if(state==null){if(!vault.isFile()){welcome();notice("Локальный профиль очищен");}else pin.setError(reason);return;}
                    MailJob.schedule(this,true);
                    if(visible){hideKeyboard(pin);showStatus(state);}
                });
            });
        });
        pin.setOnEditorActionListener((v,id,event)->{enter.performClick();return true;});
    }

    private void hideKeyboard(View view) {
        InputMethodManager manager = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
        manager.hideSoftInputFromWindow(view.getWindowToken(), 0);
    }

    void safeInsets(View v){
        v.setOnApplyWindowInsetsListener((view,insets)->{
            view.setPadding(insets.getSystemWindowInsetLeft(),insets.getSystemWindowInsetTop(),insets.getSystemWindowInsetRight(),insets.getSystemWindowInsetBottom());return insets;
        });v.requestApplyInsets();
    }
    void chatJob(Runnable run){worker.execute(run);}
    void lockChat(){welcome();}
    private void showStatus(String[] state){
        if(state.length>0 && "primary".equals(state[0])){
            try{DeliveryService.restore(this);
                android.net.wifi.WifiManager wifi=getApplicationContext().getSystemService(android.net.wifi.WifiManager.class);
                if(wifi!=null){lan=wifi.createMulticastLock("aegis-discovery");lan.setReferenceCounted(false);lan.acquire();}}
            catch(RuntimeException denied){android.widget.Toast.makeText(this,"Фоновая доставка недоступна. Оставьте Aegis открытым.",android.widget.Toast.LENGTH_LONG).show();}
        }
        opened=true;chat=new ConversationScreen(this,state);
        timer.post(new Runnable(){public void run(){
            if(!opened||chat==null)return;
            try{MailJob.core(MainActivity.this,25,new byte[0]);if(NativeBridge.blocked(vault.getAbsolutePath())){welcome();return;}chat.poll();}
            catch(RuntimeException denied){welcome();return;}timer.postDelayed(this,800);
        }});
    }
}
