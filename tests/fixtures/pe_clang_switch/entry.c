/* The DLL entry point, so that the image links without a C runtime. */
int __stdcall DllMainCRTStartup(void *module, unsigned reason, void *reserved) {
    (void)module;
    (void)reason;
    (void)reserved;
    return 1;
}
