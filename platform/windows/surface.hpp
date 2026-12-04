#pragma once
#include <windows.h>
#include <string>
namespace surface {
constexpr COLORREF bg=RGB(9,20,14),panel=RGB(22,39,28),line=RGB(43,63,48),ink=RGB(235,243,229),muted=RGB(158,180,163),lime=RGB(194,239,81);
inline void fill(HDC dc,RECT r,COLORREF c){SetDCBrushColor(dc,c);FillRect(dc,&r,(HBRUSH)GetStockObject(DC_BRUSH));}
inline void tile(HDC dc,RECT r,COLORREF c,int radius=14){auto br=SelectObject(dc,GetStockObject(DC_BRUSH));auto pen=SelectObject(dc,GetStockObject(NULL_PEN));SetDCBrushColor(dc,c);RoundRect(dc,r.left,r.top,r.right,r.bottom,radius,radius);SelectObject(dc,pen);SelectObject(dc,br);}
inline void text(HDC dc,RECT r,const std::wstring& s,HFONT font,COLORREF color,UINT flags=DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS){
 auto prev=SelectObject(dc,font);SetBkMode(dc,TRANSPARENT);SetTextColor(dc,color);DrawTextW(dc,s.c_str(),int(s.size()),&r,flags|DT_NOPREFIX);SelectObject(dc,prev);
}
inline HFONT font(int size,bool bold=false,bool mono=false){return CreateFontW(-size,0,0,0,bold?FW_BOLD:FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,mono?L"Consolas":L"Segoe UI");}
inline void drawButton(const DRAWITEMSTRUCT& d,HFONT f,bool primary){
 auto r=d.rcItem;fill(d.hDC,r,bg);tile(d.hDC,r,(d.itemState&ODS_DISABLED)?line:((d.itemState&ODS_SELECTED)?muted:(primary?lime:panel)));
 wchar_t title[128]{};GetWindowTextW(d.hwndItem,title,128);text(d.hDC,r,title,f,primary?bg:ink,DT_CENTER|DT_SINGLELINE|DT_VCENTER);
 if(d.itemState&ODS_FOCUS){InflateRect(&r,-4,-4);DrawFocusRect(d.hDC,&r);}
}
}
