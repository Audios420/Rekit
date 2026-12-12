#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#endif

typedef struct Player { int x; int y; short lives; char name[16]; int score; struct Player *next; } Player;

int level_scores[8] = {100, 250, 500, 1000, 2000, 4000, 8000, 16000};
int speed = 7;
const char *title = "SPACE ROCKS";
double gravity = 9.81;
unsigned char palette[6] = {1,2,3,0xfe,0xff,0x10};
int counter;            /* bss */
Player *players;

__attribute__((noinline)) void move_player(Player *p, int dx, int dy) {
    p->x += dx * speed;
    p->y += dy;
    if (p->y > 200) { p->lives--; p->y = 0; }
}

__attribute__((noinline)) void add_score(Player *p, int level) {
    p->score += level_scores[level & 7];
    counter++;
}

__attribute__((noinline)) Player *new_player(const char *name) {
    Player *p = (Player *)malloc(sizeof(Player));
    memset(p, 0, sizeof(Player));
    strncpy(p->name, name, 15);
    p->lives = 3;
    p->next = players;
    players = p;
    return p;
}

__attribute__((noinline)) int save_game(Player *p) {
#ifdef _WIN32
    char buf[64];
    DWORD written;
    HANDLE h = CreateFileA("save.dat", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { MessageBoxA(NULL, "Cannot save", title, MB_OK); return 0; }
    int n = sprintf(buf, "%s %d", p->name, p->score);
    WriteFile(h, buf, (DWORD)n, &written, NULL);
    CloseHandle(h);
    return 1;
#else
    FILE *f = fopen("save.dat", "w");
    if (!f) { puts("Cannot save"); return 0; }
    fprintf(f, "%s %d\n", p->name, p->score);
    fclose(f);
    return 1;
#endif
}

int main(int argc, char **argv) {
    Player *p = new_player(argc > 1 ? argv[1] : "ACE");
    for (int i = 0; i < 5; i++) { move_player(p, 1, 50); add_score(p, i); }
    printf("%s %d %d %f %d\n", title, p->score, p->lives, gravity, palette[3]);
    return save_game(p) ? 0 : 1;
}
