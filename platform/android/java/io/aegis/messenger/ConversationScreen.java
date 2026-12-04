package io.aegis.messenger;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.media.AudioManager;
import android.media.Ringtone;
import android.media.RingtoneManager;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.*;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.*;

final class ConversationScreen {
    private static final int PAPER=0xff0a140f, PANEL=0xff18291e, RULE=0xff2a3a2f,
        INK=0xffecf3e7, MUTED=0xffa4b7a8, LIME=0xffc2ef51;
    private static final String[] TABS={"Чат","Звонки","Поиск","Настройки"};
    private final MainActivity host;
    private final String myId;
    private final boolean primary;
    private final LinkedHashMap<String,Contact> contacts=new LinkedHashMap<>();
    private final SimpleDateFormat clock=new SimpleDateFormat("HH:mm",Locale.getDefault());
    private LinearLayout shell,content,items,bubbles;
    private TextView channelStatus,sendButton;
    private long channelChecked,routeChecked;
    private TextView routeStatus;
    private ScrollView scroll;
    private EditText composer;
    private Contact open;
    private int tab,revision;
    private boolean alive=true;
    private static final class Line {
        final String text,time;final boolean mine;boolean waiting,redacted;String messageId="";
        Line(String text,String time,boolean mine){this.text=text;this.time=time;this.mine=mine;}
    }
    private static final class Contact{
        String id,name,draft="";HashMap<String,Line> byId=new HashMap<>();int unread;boolean sending;
        ArrayList<Line> lines=new ArrayList<>();
        Contact(String id,String name){this.id=id;this.name=name;}
    }
    ConversationScreen(MainActivity h,String[] state){host=h;myId=state[3];primary="primary".equals(state[0]);render();}
    void close(){stopRingtone();stopAudio();alive=false;revision++;contacts.clear();open=null;composer=null;}
    private int dp(int n){return Math.round(n*host.getResources().getDisplayMetrics().density);}
    private LinearLayout box(boolean horizontal){LinearLayout v=new LinearLayout(host);v.setOrientation(horizontal?0:1);return v;}
    private GradientDrawable shape(int color,int radius,int border){GradientDrawable g=new GradientDrawable();g.setColor(color);g.setCornerRadius(dp(radius));if(border!=0)g.setStroke(dp(1),border);return g;}
    private void pad(View v,int x,int y){v.setPadding(dp(x),dp(y),dp(x),dp(y));}
    private TextView label(String s,int size,int color,boolean bold){
        TextView t=new TextView(host);t.setText(s);t.setTextColor(color);t.setTextSize(size);t.setTypeface(Typeface.create("sans-serif",bold?Typeface.BOLD:Typeface.NORMAL));t.setGravity(Gravity.CENTER_VERTICAL);return t;
    }
    private void grow(LinearLayout parent,View v){boolean row=parent.getOrientation()==0;parent.addView(v,new LinearLayout.LayoutParams(row?0:-1,row?-2:0,1));}
    private TextView button(String s,String desc,Runnable run){
        TextView v=label(s,16,LIME,true);pad(v,12,10);v.setGravity(Gravity.CENTER);v.setContentDescription(desc);v.setMinHeight(dp(44));v.setFocusable(true);v.setOnClickListener(w->run.run());return v;
    }
    private void line(LinearLayout dest){View r=new View(host);r.setBackgroundColor(RULE);dest.addView(r,-1,dp(1));}
    private EditText edit(String hint){
        EditText e=new EditText(host);e.setSingleLine(true);e.setTextColor(INK);e.setHintTextColor(MUTED);e.setTextSize(16);e.setHint(hint);e.setSaveEnabled(false);
        e.setInputType(InputType.TYPE_CLASS_TEXT);e.setBackground(shape(PAPER,12,RULE));e.setMinHeight(dp(50));pad(e,14,8);return e;
    }
    private void go(int next,Contact selected){
        if(composer!=null && open!=null)open.draft=composer.getText().toString();
        open=selected;tab=next;if(open!=null)open.unread=0;render();
    }
    private void render(){
        revision++;routeStatus=null;routeChecked=0;channelStatus=null;channelChecked=0;composer=null;sendButton=null;bubbles=null;items=null;
        shell=box(false);shell.setBackgroundColor(PAPER);host.setContentView(shell);host.safeInsets(shell);
        LinearLayout mast=box(true);mast.setGravity(Gravity.CENTER_VERTICAL);pad(mast,18,8);shell.addView(mast);
        android.widget.ImageView stripes=new android.widget.ImageView(host);stripes.setImageResource(R.drawable.aegis_mark);mast.addView(stripes,dp(33),dp(33));
        TextView brand=label("  AEGIS",26,INK,true);brand.setLetterSpacing(0.06f);brand.setTypeface(Typeface.MONOSPACE,Typeface.BOLD);mast.addView(brand);
        mast.addView(label("  / p2p",15,MUTED,false));
        LinearLayout tabs=box(true);shell.addView(tabs);
        for(int i=0;i<TABS.length;i++){
            int idx=i;LinearLayout cell=box(false);tabs.addView(cell,new LinearLayout.LayoutParams(0,-2,1));
            TextView t=button(TABS[i],TABS[i],()->go(idx,null));pad(t,1,6);t.setTextSize(14);t.setTextColor(i==tab?LIME:MUTED);cell.addView(t,-1,-2);
            View under=new View(host);under.setBackgroundColor(i==tab?LIME:RULE);cell.addView(under,-1,dp(2));
        }
        voiceBar=box(true);shell.addView(voiceBar);drawVoice();
        content=box(false);grow(shell,content);
        if(tab==0&&open!=null)thread();else if(tab==0)chats();else if(tab==1){heading("Звонки");if(contacts.isEmpty())note("Откройте диалог через поиск, чтобы позвонить.");for(Contact c:contacts.values())content.addView(button("☎   "+c.name,"Позвонить",()->dial(c.id)));}else if(tab==2)search();else settings();
    }
    private void heading(String s){TextView t=label(s,22,INK,true);pad(t,18,15);content.addView(t);}
    private void note(String s){TextView t=label(s,15,MUTED,false);pad(t,18,10);content.addView(t);}
    private void listContainer(){ScrollView s=new ScrollView(host);grow(content,s);items=box(false);s.addView(items);}
    private void chats(){
        heading("Диалоги");listContainer();fillList();TextView start=button("Найти собеседника  →","Найти собеседника",()->go(2,null));start.setBackground(shape(PANEL,8,RULE));content.addView(start,-1,-2);
    }
    private void fillList(){items.removeAllViews();if(contacts.isEmpty()){TextView empty=label("Здесь появятся ваши диалоги",15,MUTED,false);pad(empty,18,16);items.addView(empty);return;}
        ArrayList<Contact> order=new ArrayList<>(contacts.values());Collections.reverse(order);for(Contact c:order)row(items,c);}
    private void row(LinearLayout container,Contact c){
        LinearLayout r=box(true);r.setGravity(Gravity.CENTER_VERTICAL);pad(r,16,12);container.addView(r);
        String initial=c.name.isEmpty()?"·":c.name.substring(0,c.name.offsetByCodePoints(0,1)).toUpperCase(Locale.ROOT);
        TextView avatar=label(initial,21,INK,true);avatar.setGravity(Gravity.CENTER);avatar.setBackground(shape(0xff304936,30,RULE));r.addView(avatar,dp(45),dp(45));
        LinearLayout body=box(false);pad(body,12,0);grow(r,body);body.addView(label(c.name,17,INK,true));
        Line last=c.lines.isEmpty()?null:c.lines.get(c.lines.size()-1);
        TextView preview=label(last==null?c.id:last.text,13,MUTED,false);preview.setSingleLine(true);preview.setEllipsize(android.text.TextUtils.TruncateAt.END);body.addView(preview);
        if(c.unread>0)r.addView(label(Integer.toString(c.unread),15,LIME,true));else if(last!=null)r.addView(label(last.time,12,MUTED,false));
        r.setOnLongClickListener(v->{keyMenu(c);return true;});
        r.setFocusable(true);r.setOnClickListener(v->go(0,c));line(container);
    }
    private void keyMenu(Contact c){
        if(!primary)return;
        String[] actions={"Удалить ключ","Заблокировать"};
        new android.app.AlertDialog.Builder(host).setTitle(c.name).setItems(actions,(dialog,index)->{
            boolean block=index==1;
            String detail=block?"История станет недоступна. Этот контакт больше не сможет вам писать."
                :"Ваши прежние сообщения станут недоступны на этом устройстве и у собеседника после прямого соединения. Для новых сообщений Aegis создаст новый ключ.";
            new android.app.AlertDialog.Builder(host).setMessage(detail).setNegativeButton("Отмена",null)
                .setPositiveButton(actions[index],(d,i)->host.chatJob(()->{
                    try{call(block?32:31,c.id);host.runOnUiThread(()->{if(alive){channelChecked=0;poll();Toast.makeText(host,block?"Контакт заблокирован":"Ключ удалён",Toast.LENGTH_SHORT).show();}});}
                    catch(RuntimeException e){host.runOnUiThread(()->{if(alive)Toast.makeText(host,e.getMessage(),Toast.LENGTH_LONG).show();});}
                })).show();
        }).show();
    }
    private void search(){
        heading("Найти пользователя");if(!primary){note("Поиск доступен на основном устройстве.");return;}
        LinearLayout r=box(true);pad(r,14,6);content.addView(r);
        EditText field=edit("Имя, ID или приглашение");field.setImeOptions(EditorInfo.IME_ACTION_SEARCH);grow(r,field);
        TextView status=label("",15,MUTED,false);pad(status,18,8);
        TextView find=button("Найти","Искать по имени или ID",()->{});r.addView(find);content.addView(status);listContainer();
        Runnable task=()->{String query=field.getText().toString().trim();if(query.isEmpty()||!find.isEnabled())return;
            int request=revision;find.setEnabled(false);items.removeAllViews();status.setText("Ищем…");
            host.getSystemService(InputMethodManager.class).hideSoftInputFromWindow(field.getWindowToken(),0);
            host.chatJob(()->{try{
                String[] result=call(26,query).split("\n",3);if(result.length!=3)throw new IllegalStateException("Ошибка ответа");
                host.runOnUiThread(()->{if(!alive||revision!=request)return;find.setEnabled(true);Contact c=contact(result[0],result[1]);status.setText(result[2].equals("1")?"В сети":"Сейчас недоступен");row(items,c);});
            }catch(RuntimeException e){host.runOnUiThread(()->{if(alive&&revision==request){find.setEnabled(true);status.setText(e.getMessage());}});}});
        };
        find.setOnClickListener(v->task.run());field.setOnEditorActionListener((v,i,e)->{task.run();return true;});
    }
    private Contact contact(String id,String name){Contact c=contacts.get(id);if(c==null){c=new Contact(id,name);contacts.put(id,c);}else if(!name.equals(id))c.name=name;return c;}
    private void thread(){
        LinearLayout h=box(true);h.setGravity(Gravity.CENTER_VERTICAL);pad(h,8,7);content.addView(h);h.addView(button("←","К диалогам",()->go(0,null)));
        LinearLayout info=box(false);grow(h,info);info.addView(label(open.name,20,INK,true));channelStatus=label("Нет соединения с собеседником",12,MUTED,false);info.addView(channelStatus);h.addView(button("☎","Позвонить",()->dial(open.id)));line(content);
        scroll=new ScrollView(host);scroll.setFillViewport(true);grow(content,scroll);bubbles=box(false);pad(bubbles,14,10);scroll.addView(bubbles);
        for(Line m:open.lines)bubble(m);
        LinearLayout bottom=box(true);bottom.setGravity(Gravity.CENTER_VERTICAL);pad(bottom,10,9);content.addView(bottom);
        composer=edit("Сообщение…");composer.setText(open.draft);grow(bottom,composer);
        TextView send=sendButton=button("➜","Отправить сообщение",()->send());send.setTextColor(PAPER);send.setBackground(shape(LIME,30,0));
        LinearLayout.LayoutParams action=new LinearLayout.LayoutParams(dp(48),dp(48));action.leftMargin=dp(8);bottom.addView(send,action);
        composer.setImeOptions(EditorInfo.IME_ACTION_SEND);composer.setOnEditorActionListener((v,i,e)->{send();return true;});bottom();
    }
    private void bottom(){ScrollView s=scroll;s.post(()->s.fullScroll(View.FOCUS_DOWN));}
    private void bubble(Line m){
        LinearLayout row=box(true);row.setGravity(m.mine?Gravity.RIGHT:Gravity.LEFT);bubbles.addView(row);
        LinearLayout tile=box(false);pad(tile,13,7);tile.setBackground(shape(m.mine?LIME:PANEL,13,0));LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-2,-2);lp.topMargin=dp(8);row.addView(tile,lp);
        TextView msg=label(m.text,16,m.mine?PAPER:INK,false);msg.setMaxWidth(Math.max(dp(140),host.getResources().getDisplayMetrics().widthPixels*3/4-dp(25)));msg.setTextIsSelectable(true);tile.addView(msg);
        TextView time=label(caption(m),11,m.mine?0xff34442b:MUTED,false);time.setGravity(Gravity.RIGHT);if(!m.messageId.isEmpty())time.setTag(m.messageId);tile.addView(time);
    }
    private String caption(Line m){return m.time+(m.mine&&!m.redacted?(m.waiting?"  ·  Ожидание":"  ·  Доставлено"):"");}
    private void append(Contact c,String text,boolean mine,long timestamp,boolean restored,String id,boolean waiting,boolean redacted){
        Line l=new Line(text,clock.format(new Date(timestamp)),mine);l.messageId=id;l.waiting=waiting;l.redacted=redacted;if(!id.isEmpty())c.byId.put(id,l);c.lines.add(l);
        contacts.remove(c.id);contacts.put(c.id,c);
        if(c==open&&bubbles!=null){bubble(l);bottom();}else{if(!mine&&!restored)c.unread++;if(tab==0&&items!=null)fillList();}
    }
    private void send(){
        Contact c=open;String msg=composer.getText().toString();if(c.sending||msg.trim().isEmpty())return;c.sending=true;
        host.chatJob(()->{try{call(27,c.id+"\n"+msg);host.runOnUiThread(()->{if(!alive)return;c.sending=false;
            if(open==c&&composer!=null&&composer.getText().toString().equals(msg)){composer.setText("");c.draft="";}else if(c.draft.equals(msg))c.draft="";
            poll();});}catch(RuntimeException e){host.runOnUiThread(()->{if(alive){c.sending=false;Toast.makeText(host,"Не удалось сохранить сообщение в очереди",Toast.LENGTH_LONG).show();}});}});
    }
    private LinearLayout voiceBar;
    private String voiceState="",audioToken="";
    private VoiceAudio audio;
    private Ringtone ringtone;

    private void stopRingtone() {
        if (ringtone != null) {
            ringtone.stop();
            ringtone = null;
        }
    }

    private void updateRingtone(boolean incoming) {
        stopRingtone();
        if (!incoming) return;
        AudioManager manager = host.getSystemService(AudioManager.class);
        if (manager == null || manager.getRingerMode() != AudioManager.RINGER_MODE_NORMAL) return;
        try {
            ringtone = RingtoneManager.getRingtone(host,
                RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE));
            if (ringtone != null) {
                ringtone.setLooping(true);
                ringtone.play();
            }
        } catch (RuntimeException unavailable) {
            stopRingtone();
        }
    }
    private void stopAudio(){
        if(audio!=null){audio.stop();audio=null;}
        audioToken="";
    }
    private void dial(String id){host.withMicrophone(()->voiceAction(44,id));}
    private void voiceAction(int op,String id){
        if(!alive)return;
        host.chatJob(()->{
            try{call(op,id);}
            catch(RuntimeException e){host.runOnUiThread(()->{if(alive)Toast.makeText(host,e.getMessage(),Toast.LENGTH_LONG).show();});}
        });
    }
    private void updateVoice(){
        String state=call(43,"");
        if(state.equals(voiceState))return;
        voiceState=state;
        String[] parts=state.split("\n",4);
        updateRingtone(parts.length==4 && parts[0].equals("incoming"));
        String active=parts.length==4 && parts[0].equals("active")?parts[1]:"";
        if(!active.equals(audioToken)){
            stopAudio();
            if(!active.isEmpty()){
                audioToken=active;audio=new VoiceAudio();audio.start(host,active,()->{
                    if(!alive||!active.equals(audioToken))return;
                    voiceAction(46,active);
                    Toast.makeText(host,"Разговор завершён",Toast.LENGTH_SHORT).show();
                });
            }
        }
        drawVoice();
    }
    private void drawVoice(){
        voiceBar.removeAllViews();
        String[] parts=voiceState.split("\n",4);
        if(parts.length!=4)return;
        String token=parts[1];
        String title=switch(parts[0]){
            case "incoming" -> "Входящий звонок";
            case "outgoing" -> "Вызов";
            case "active" -> "Разговор";
            case "signal" -> "Сигнал вызова · у контакта старая версия";
            default -> "Соединение";
        };
        TextView status=label(title+" · "+parts[3],15,INK,true);pad(status,10,6);grow(voiceBar,status);
        boolean incoming=parts[0].equals("incoming");
        if(incoming)voiceBar.addView(button("Ответить","Ответить",()->host.withMicrophone(()->voiceAction(45,token))));
        voiceBar.addView(button(incoming?"Отклонить":"Завершить","Завершить вызов",()->voiceAction(46,token)));
    }
    private static String decode(byte[] b){return new String(b,StandardCharsets.UTF_8);}
    private String call(int op,String data){return decode(MailJob.core(host,op,data.getBytes(StandardCharsets.UTF_8)));}
    void poll(){
        if(!alive||!primary)return;
        updateVoice();
        long now=android.os.SystemClock.elapsedRealtime();
        if(routeStatus!=null && (routeChecked==0||now-routeChecked>=5000)){
            routeChecked=now;
            String value=call(48,"");routeStatus.setText(value);routeStatus.setVisibility(value.isEmpty()?View.GONE:View.VISIBLE);
        }
        if(channelStatus!=null && open!=null && (channelChecked==0 || now-channelChecked>=2000)){
            channelChecked=now;
            String state=call(30,open.id);boolean ready=state.equals("tls13");
            boolean blocked=state.startsWith("block");
            channelStatus.setText(switch(state){
                case "upgrade" -> "Собеседнику нужна версия 0.3.4";
                case "needs-invite" -> "Для первой связи через интернет вставьте приглашение собеседника в поиск";
                case "tls13" -> "TLS 1.3 · Ключи согласованы";
                case "blocked" -> "Контакт заблокирован";
                case "block-pending" -> "Заблокирован · ждём подтверждения";
                case "revoke-pending" -> "Ключ удалён · ждём подтверждения";
                default -> "Нет соединения с собеседником";});
            if(composer!=null && sendButton!=null){composer.setEnabled(!blocked);sendButton.setEnabled(!blocked);sendButton.setAlpha(blocked?0.35f:1f);}
            channelStatus.setTextColor(ready?LIME:MUTED);
        }
        for(int i=0;i<48;i++){
            String data=call(28,"");if(data.isEmpty())return;
            String[] row=data.split("\n",5);if(row.length!=5)throw new IllegalStateException("История повреждена");
            if(row[0].equals("reload")){
                for(Contact c:contacts.values()){c.lines.clear();c.byId.clear();c.unread=0;}
                if(bubbles!=null)bubbles.removeAllViews();
                if(items!=null)items.removeAllViews();
                channelChecked=0;
                continue;
            }
            Contact c=contact(row[2],row[3]);if(row[0].equals("contact")){if(items!=null&&tab==0)fillList();continue;}String[] tag=row[0].split(":",2);String key=tag.length==2?tag[1]:"";
            if(tag[0].equals("receipt")){Line line=c.byId.get(key);if(line!=null&&line.waiting){line.waiting=false;
                if(c==open&&bubbles!=null){TextView stamp=bubbles.findViewWithTag(key);if(stamp!=null)stamp.setText(caption(line));}}
                continue;
            }
            boolean waiting=tag[0].equals("waiting");
            append(c,row[4],waiting||tag[0].equals("mine-redacted")||tag[0].equals("delivered")||tag[0].equals("true"),Long.parseLong(row[1]),tag[0].equals("past")||tag[0].endsWith("redacted"),key,waiting,tag[0].endsWith("redacted"));
        }
    }
    private void invite(){
        String endpoints=LocalRoute.describe(host);
        host.chatJob(()->{try{String link=call(29,endpoints);host.runOnUiThread(()->{
            if(!alive)return;host.getSystemService(android.content.ClipboardManager.class).setPrimaryClip(android.content.ClipData.newPlainText("Aegis",link));
            Toast.makeText(host,"Приглашение скопировано. Собеседник может вставить его в поиск.",Toast.LENGTH_LONG).show();
        });}catch(RuntimeException e){host.runOnUiThread(()->{if(alive)Toast.makeText(host,e.getMessage(),Toast.LENGTH_LONG).show();});}});
    }
    private void settings(){
        heading("Настройки");LinearLayout card=box(false);pad(card,18,16);card.setBackground(shape(PANEL,14,RULE));content.addView(card);
        card.addView(label("Ваш ID",19,INK,true));TextView id=label(myId,18,LIME,true);id.setTypeface(Typeface.MONOSPACE);id.setTextIsSelectable(true);card.addView(id);
        card.addView(button("Скопировать ID","Скопировать ID",()->host.getSystemService(android.content.ClipboardManager.class).setPrimaryClip(android.content.ClipData.newPlainText("Aegis ID",myId))));
        if(primary)card.addView(button("Скопировать приглашение","Скопировать приглашение для прямой связи",this::invite));
        if(primary){routeStatus=label("",15,MUTED,false);pad(routeStatus,12,8);card.addView(routeStatus);routeStatus.setVisibility(View.GONE);}
        note("Шифрование переписки   ·   TLS 1.3");line(content);content.addView(button("Фоновое управление","Фоновое управление",()->host.startActivity(new android.content.Intent(host,ManagementSetupActivity.class))));
        content.addView(button("Заблокировать","Заблокировать профиль",host::lockChat));
    }
}
