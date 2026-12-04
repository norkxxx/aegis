#pragma once
#include "aegis/network.hpp"
#include <windows.h>
#include <mmsystem.h>
#include <array>
#include <atomic>
#include <cstring>
#include <thread>

namespace voice_audio {
constexpr size_t frameSize = 640;
struct Buffer {
    std::array<char, frameSize> pcm{};
    WAVEHDR header{};
    void init() {
        header.lpData = pcm.data();
        header.dwBufferLength = static_cast<DWORD>(pcm.size());
    }
};
struct Device {
    HWAVEIN input{};
    HWAVEOUT output{};
    std::array<Buffer,4> capture{}, playback{};
    ~Device() {
        if(input) {
            waveInReset(input);
            for(auto& b:capture)if(b.header.dwFlags & WHDR_PREPARED)waveInUnprepareHeader(input,&b.header,sizeof(WAVEHDR));
            waveInClose(input);
        }
        if(output) {
            waveOutReset(output);
            for(auto& b:playback)if(b.header.dwFlags & WHDR_PREPARED)waveOutUnprepareHeader(output,&b.header,sizeof(WAVEHDR));
            waveOutClose(output);
        }
    }
    static void check(MMRESULT status) {
        if(status!=MMSYSERR_NOERROR)throw aegis::Error("audio device unavailable");
    }
    void open() {
        WAVEFORMATEX format{WAVE_FORMAT_PCM,1,16000,32000,2,16,0};
        check(waveInOpen(&input,WAVE_MAPPER,&format,0,0,CALLBACK_NULL));
        check(waveOutOpen(&output,WAVE_MAPPER,&format,0,0,CALLBACK_NULL));
        for(auto& b:capture){
            b.init();check(waveInPrepareHeader(input,&b.header,sizeof(WAVEHDR)));
            check(waveInAddBuffer(input,&b.header,sizeof(WAVEHDR)));
        }
        for(auto& b:playback){b.init();check(waveOutPrepareHeader(output,&b.header,sizeof(WAVEHDR)));}
        check(waveInStart(input));
    }
    void run(std::stop_token stop,const std::string& token) {
        open();
        size_t in=0,out=0;
        while(!stop.stop_requested()) {
            auto& b=capture[in];
            if(!(b.header.dwFlags & WHDR_DONE)){Sleep(3);continue;}
            if(b.header.dwBytesRecorded!=frameSize)throw aegis::Error("short audio capture");
            auto packet=token;
            packet.append(b.pcm.data(),frameSize);
            check(waveInAddBuffer(input,&b.header,sizeof(WAVEHDR)));
            in=(in+1)%capture.size();
            auto pcm=aegis::net::call("voice-pcm",{aegis::as_bytes(packet)});
            auto& speaker=playback[out];
            if(pcm.size()==frameSize && !(speaker.header.dwFlags & WHDR_INQUEUE) && !stop.stop_requested()){
                std::memcpy(speaker.pcm.data(),pcm.data(),frameSize);
                check(waveOutWrite(output,&speaker.header,sizeof(WAVEHDR)));
                out=(out+1)%playback.size();
            }
        }
    }
};
class Stream {
    std::atomic_bool failed{};
    std::jthread thread;
public:
    bool error(){return failed.exchange(false);}
    void stop(){thread=std::jthread{};}
    void start(std::string token){
        stop();failed=false;
        thread=std::jthread([this,token=std::move(token)](std::stop_token stop){
            try{Device audio;audio.run(stop,token);}
            catch(const std::exception&){if(!stop.stop_requested())failed=true;}
        });
    }
};
}
