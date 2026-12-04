package io.aegis.messenger;

import android.media.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

final class VoiceAudio {
    private static final int RATE=16000, FRAME=640;
    private volatile boolean stopped;
    private AudioRecord microphone;

    synchronized void stop() {
        stopped=true;
        if(microphone!=null && microphone.getRecordingState()==AudioRecord.RECORDSTATE_RECORDING)microphone.stop();
    }

    void start(MainActivity host,String token,Runnable failed) {
        new Thread(()->{
            AudioRecord input=null;
            AudioTrack output=null;
            byte[] frame=new byte[32+FRAME];
            System.arraycopy(token.getBytes(StandardCharsets.US_ASCII),0,frame,0,32);
            try {
                int format=AudioFormat.ENCODING_PCM_16BIT;
                int capture=Math.max(FRAME*4,AudioRecord.getMinBufferSize(RATE,AudioFormat.CHANNEL_IN_MONO,format));
                input=new AudioRecord(MediaRecorder.AudioSource.VOICE_COMMUNICATION,RATE,AudioFormat.CHANNEL_IN_MONO,format,capture);
                int play=Math.max(FRAME*4,AudioTrack.getMinBufferSize(RATE,AudioFormat.CHANNEL_OUT_MONO,format));
                output=new AudioTrack.Builder().setAudioAttributes(new AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION).setContentType(AudioAttributes.CONTENT_TYPE_SPEECH).build())
                    .setAudioFormat(new AudioFormat.Builder().setEncoding(format).setSampleRate(RATE)
                    .setChannelMask(AudioFormat.CHANNEL_OUT_MONO).build()).setBufferSizeInBytes(play).build();
                synchronized(this){
                    if(stopped)return;
                    microphone=input;
                    input.startRecording();
                    if(input.getRecordingState()!=AudioRecord.RECORDSTATE_RECORDING)throw new IllegalStateException();
                }
                output.play();
                while(!stopped){
                    int offset=32;
                    while(offset<frame.length && !stopped){
                        int n=input.read(frame,offset,frame.length-offset,AudioRecord.READ_BLOCKING);
                        if(n<=0)throw new IllegalStateException();
                        offset+=n;
                    }
                    if(stopped)break;
                    byte[] pcm=MailJob.core(host,47,frame);
                    if(!stopped && pcm.length>0 && output.write(pcm,0,pcm.length,AudioTrack.WRITE_BLOCKING)!=pcm.length)
                        throw new IllegalStateException();
                }
            }catch(RuntimeException error){
                if(!stopped)host.runOnUiThread(failed);
            }finally{
                Arrays.fill(frame,(byte)0);
                synchronized(this){microphone=null;if(input!=null)input.release();}
                if(output!=null)output.release();
            }
        },"Aegis voice").start();
    }
}
