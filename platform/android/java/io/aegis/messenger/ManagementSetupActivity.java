package io.aegis.messenger;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.WindowManager;
import android.text.InputType;
import android.text.InputFilter;
import android.widget.*;
import java.io.*;
import java.util.Arrays;

public final class ManagementSetupActivity extends Activity {
    private byte[] root,route;
    private TextView state;
    private EditText pin;
    private Button start;
    private void pick(int code) {
        Intent file=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE);
        startActivityForResult(file,code);
    }
    @Override public void onCreate(Bundle bundle) {
        super.onCreate(bundle);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        LinearLayout form=new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);form.setPadding(24,28,24,24);setContentView(form);
        TextView title=new TextView(this);title.setText("Фоновое управление Aegis");title.setTextSize(22);form.addView(title);
        Button trust=new Button(this);trust.setText("Выбрать доверенный admin.pub");form.addView(trust);trust.setOnClickListener(v->pick(1));
        Button config=new Button(this);config.setText("Выбрать подписанный файл маршрута");form.addView(config);config.setOnClickListener(v->pick(2));
        pin=new EditText(this);pin.setHint("PIN профиля");pin.setSaveEnabled(false);
        pin.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_NO);
        pin.setInputType(InputType.TYPE_CLASS_NUMBER|InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        pin.setFilters(new InputFilter[]{new InputFilter.LengthFilter(6)});form.addView(pin);
        start=new Button(this);start.setText("Включить получение команд");form.addView(start);
        state=new TextView(this);form.addView(state);
        start.setOnClickListener(v->enable());refresh();
    }
    private void refresh(){
        state.setText((root==null?"Выберите ключ администратора. ":"Ключ выбран. ")+(route==null?"Выберите маршрут.":"Маршрут выбран."));
        start.setEnabled(root!=null && route!=null);
    }
    @Override protected void onActivityResult(int code,int result,Intent data){
        super.onActivityResult(code,result,data);
        if(result!=RESULT_OK || data==null || data.getData()==null || (code!=1 && code!=2))return;
        try(InputStream in=getContentResolver().openInputStream(data.getData());ByteArrayOutputStream out=new ByteArrayOutputStream()){
            if(in==null)throw new IOException();
            byte[] buf=new byte[512];int n;
            while((n=in.read(buf))!=-1){if(out.size()+n>8192)throw new IOException();out.write(buf,0,n);}
            if(code==1)root=out.toByteArray();else route=out.toByteArray();
            refresh();
        }catch(Exception e){state.setText("Не удалось прочитать файл.");}
    }
    private void enable(){
        byte[] secret=new byte[pin.length()];
        for(int i=0;i<secret.length;i++)secret[i]=(byte)pin.getText().charAt(i);
        pin.getText().clear();start.setEnabled(false);
        final byte[] trusted=root, signed=route;
        new Thread(()->{
            String result;
            try{

                ManagementKey.setup(new File(getFilesDir(),"profile.aegis").getAbsolutePath(),secret,
                        ManagementKey.publicKey(),trusted,signed);
                ManagementJob.schedule(this);
                result="Фоновое получение включено. Время следующей проверки назначает Android.";
            }catch(Exception e){result="Проверьте PIN, подпись маршрута, профиль.";}
            finally{Arrays.fill(secret,(byte)0);}
            String text=result;
            runOnUiThread(()->{if(!isDestroyed()){state.setText(text);start.setEnabled(true);}});
        }).start();
    }
}
