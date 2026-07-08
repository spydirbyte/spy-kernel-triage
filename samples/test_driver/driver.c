struct file_operations {
    long (*unlocked_ioctl)(unsigned int cmd, unsigned long arg);
    int (*open)(void);
};

typedef int (*callback_t)(int);

int helper_func(int x) {
    return x + 1;
}

int deeply_nested_func(int x) {
    return helper_func(x) * 2;
}

long vulnerable_ioctl(unsigned int cmd, unsigned long arg) {
    int y = deeply_nested_func((int)arg);
    return y;
}

int driver_open(void) {
    return 0;
}

struct file_operations my_fops = {
    .unlocked_ioctl = vulnerable_ioctl,
    .open = driver_open,
};

int call_through_pointer(callback_t cb, int val) {
    return cb(val);  /* unresolved indirect call - can't statically pin down cb's target */
}

int dead_code_func(void) {
    return 42;
}
