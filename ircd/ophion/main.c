/* This file is in the public domain. */

extern int ophion_main(int argc, char * const argv[]);

#ifdef _WIN32
# include <windows.h>
# include <stdlib.h>  /* __argc, __argv */

int WINAPI
WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow)
{
	(void)hInstance;
	(void)hPrevInstance;
	(void)lpCmdLine;
	(void)nCmdShow;
	return ophion_main(__argc, (char * const *)__argv);
}
#endif

int
main(int argc, char * const argv[])
{
	return ophion_main(argc, argv);
}
