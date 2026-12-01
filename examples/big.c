/* Big: an inventory report with many functions, a pointer table of strings,
   a string used in several places and a wide-character string.
   usage: big [discount_percent] */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifdef _MSC_VER
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

typedef struct {
    int category;
    const char *name;
    int quantity;
    int price_cents;
} Item;

static const char *category_names[] = {"Hardware", "Software", "Books", "Games"};

static Item items[] = {
    {0, "Keyboard", 12, 4999}, {0, "Mouse", 30, 1999},   {0, "Monitor", 5, 18999},
    {1, "Editor", 100, 2500},  {1, "Compiler", 7, 9900}, {2, "C Primer", 14, 3550},
    {2, "Algorithms", 3, 7200}, {3, "Chess", 25, 1500},  {3, "Puzzle", 0, 800},
};

#define ITEM_COUNT ((int)(sizeof(items) / sizeof(items[0])))

NOINLINE void print_banner(void) {
    puts("********************");
    puts("* INVENTORY REPORT *");
    puts("********************");
}

NOINLINE void print_separator(void) { puts("--------------------"); }

NOINLINE long line_value(const Item *item) { return (long)item->quantity * item->price_cents; }

NOINLINE int is_low_stock(const Item *item) { return item->quantity < 6; }

NOINLINE long apply_discount(long cents, int percent) { return cents - cents * percent / 100; }

NOINLINE long total_value(void) {
    long total = 0;
    for (int i = 0; i < ITEM_COUNT; ++i) total += line_value(&items[i]);
    return total;
}

NOINLINE void print_money(const char *label, long cents) {
    printf("%s: %ld.%02ld\n", label, cents / 100, cents % 100);
}

NOINLINE void print_item(const Item *item) {
    printf("  %-12s x%-3d ", item->name, item->quantity);
    print_money("value", line_value(item));
    if (item->quantity == 0)
        puts("    OUT OF STOCK");
    else if (is_low_stock(item))
        puts("    low stock");
}

NOINLINE void print_category(int category) {
    print_separator();
    printf("[%s]\n", category_names[category]);
    for (int i = 0; i < ITEM_COUNT; ++i)
        if (items[i].category == category) print_item(&items[i]);
}

NOINLINE const Item *most_valuable(void) {
    const Item *best = &items[0];
    for (int i = 1; i < ITEM_COUNT; ++i)
        if (line_value(&items[i]) > line_value(best)) best = &items[i];
    return best;
}

NOINLINE int count_out_of_stock(void) {
    int n = 0;
    for (int i = 0; i < ITEM_COUNT; ++i) n += items[i].quantity == 0;
    return n;
}

NOINLINE void print_summary(int discount) {
    long total = total_value();
    print_separator();
    print_money("Total", total);
    print_money("After discount", apply_discount(total, discount));
    printf("Top item: %s\n", most_valuable()->name);
    printf("Out of stock: %d\n", count_out_of_stock());
}

NOINLINE void print_footer(void) {
    wprintf_s(L"%ls\n", L"End of report");
}

int main(int argc, char **argv) {
    int discount = argc > 1 ? atoi(argv[1]) : 10;
    if (discount < 0 || discount > 90) {
        puts("Invalid discount");
        return 1;
    }
    print_banner();
    for (int c = 0; c < 4; ++c) print_category(c);
    print_summary(discount);
    fflush(stdout);
    print_footer();
    return 0;
}
