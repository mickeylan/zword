/* Eight calibration choices on an unsigned sensor reading. */
__declspec(dllexport) unsigned adjust_sample(unsigned channel, unsigned reading)
{
    switch (channel & 7u) {
        case 0: return reading | 0x52u;
        case 1: return reading * 11u;
        case 2: return reading - 57u;
        case 3: return reading & 0x733u;
        case 4: return reading ^ 0x2914u;
        case 5: return reading * (reading + 2u);
        case 6: return reading + 91u;
        default: return reading >> 5;
    }
}
