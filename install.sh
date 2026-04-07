#!/bin/bash

echo "╔════════════════════════════╗"
echo "║   Installing NEXA Scanner  ║"
echo "╚════════════════════════════╝"

# Install Python packages
pip3 install -e .

# Make nexa command available
chmod +x nexa.py

echo ""
echo "✓ Installation Complete!"
echo "✓ Now you can run 'nexa' from anywhere"
echo ""

# Ask to run
read -p "Run NEXA now? (y/n): " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    nexa
fi