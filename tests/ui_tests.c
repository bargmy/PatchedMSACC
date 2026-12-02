#define MSACC_UNIT_TEST
#define MSACC_UI_TEST
#define _WIN32_WINNT 0x0603
#include <stdio.h>
#include <wchar.h>
#include "installer.c"
static int errors;
static void check(BOOL ok,const char *name){printf("%s %s\n",ok?"PASS":"FAIL",name);if(!ok)errors++;}
static BOOL rect_matches(HWND child,int x,int y,int width,int height){
    RECT r;if(!child||!GetWindowRect(child,&r))return FALSE;
    MapWindowPoints(HWND_DESKTOP,GetParent(child),(POINT *)&r,2);
    return r.left==x&&r.top==y&&r.right-r.left==width&&r.bottom-r.top==height;
}
static BOOL text_matches(HWND control,const WCHAR *expected){WCHAR text[256];GetWindowTextW(control,text,256);return lstrcmpW(text,expected)==0;}
static BOOL default_font(HWND control){return SendMessageW(control,WM_GETFONT,0,0)==0;}
static BOOL CALLBACK count_child(HWND child,LPARAM context){(*(int *)context)++;(void)child;return TRUE;}
int wmain(int argc,WCHAR **argv){
    if(argc!=2)return 2;instance=GetModuleHandleW(NULL);if(!init_crypto()||!join_path(backup_root,argv[1],L"absent-ui-backup"))return 3;
    native64=FALSE;select_payloads();
    struct { WCHAR text[256]; DWORD sentinel; } message={{0},0x12345678};
    SetLastError(ERROR_INVALID_HANDLE);
    check(signin_error_text(message.text,COUNT_OF(message.text),SIGNIN_VERIFICATION_FAILED,SIGNIN_VERIFY_ERROR)&&
          wcsstr(message.text,L"0xA004F501")&&message.sentinel==0x12345678,"verification failure formats the worker error within the message buffer");
    check(signin_error_text(message.text,COUNT_OF(message.text),SIGNIN_FAILED,ERROR_ACCESS_DENIED)&&
          wcsstr(message.text,L"0x00000005"),"sign-in message uses the provided code independently of UI last error");
    struct { WCHAR text[4]; WCHAR sentinel; } short_message={{0},L'Z'};
    check(!signin_error_text(short_message.text,COUNT_OF(short_message.text),SIGNIN_FAILED,ERROR_ACCESS_DENIED)&&
          short_message.sentinel==L'Z',"a small sign-in error buffer remains bounded");
    check(signin_result(0)==SIGNIN_UPDATED&&signin_result(1)==SIGNIN_SKIPPED&&signin_result(ERROR_CANCELLED)==SIGNIN_CANCELED&&
          signin_result((DWORD)HRESULT_FROM_WIN32(ERROR_CANCELLED))==SIGNIN_CANCELED&&
          signin_result(SIGNIN_VERIFY_ERROR)==SIGNIN_VERIFICATION_FAILED&&signin_result(0x80070005u)==SIGNIN_FAILED,
          "child exit codes distinguish all sign-in outcomes");
    WNDCLASSW klass;zero_bytes(&klass,sizeof(klass));klass.lpfnWndProc=window_proc;klass.hInstance=instance;klass.lpszClassName=L"MSAccReviverUITest";klass.hbrBackground=(HBRUSH)(COLOR_WINDOW+1);RegisterClassW(&klass);
    main_window=CreateWindowW(klass.lpszClassName,L"MS Acc Reviver",WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX,0,0,500,190,NULL,NULL,instance,NULL);
    RECT r;GetWindowRect(main_window,&r);check(r.right-r.left==500&&r.bottom-r.top==190,"original 500x190 main window");
    check(rect_matches(status_window,24,24,432,42)&&rect_matches(install_button,70,82,150,40)&&rect_matches(revert_button,260,82,150,40),"original main control geometry");
    int count=0;EnumChildWindows(main_window,count_child,(LPARAM)&count);
    check(count==3&&default_font(status_window)&&default_font(install_button)&&default_font(revert_button),"three original-style controls, default font, no checkbox/banner");
    HWND popup=create_warning(warning_text);GetWindowRect(popup,&r);
    HWND text=FindWindowExW(popup,NULL,L"STATIC",NULL),quit=GetDlgItem(popup,2001),cont=GetDlgItem(popup,2002);
    check(r.right-r.left==560&&r.bottom-r.top==190&&rect_matches(text,24,24,505,60)&&rect_matches(quit,145,100,110,34)&&rect_matches(cont,295,100,110,34),"original warning popup and control geometry");
    check(text_matches(text,warning_text)&&text_matches(quit,L"Quit")&&text_matches(cont,L"Continue")&&default_font(text)&&default_font(quit)&&default_font(cont),"exact requested warning, Quit/Continue and no font override");
    SendMessageW(popup,WM_COMMAND,2002,0);check(warning_choice==1&&!IsWindow(popup),"Continue accepts and closes popup");
    popup=create_warning(L"wlidsvc might crash or not work at all.");SendMessageW(popup,WM_COMMAND,2001,0);check(warning_choice==0&&!IsWindow(popup),"Quit rejects and closes popup");
    /* Never show windows, invoke worker_thread or touch real system/service paths. */
    DestroyWindow(main_window);BCryptCloseAlgorithmProvider(hash_algorithm,0);return errors?1:0;
}
