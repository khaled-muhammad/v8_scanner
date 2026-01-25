import re

text = """
Warning: fopen('): failed to open stream: No such file or directory in /hj/var/www/showimage.php on line 13

Warning: fpassthru() expects parameter 1 to be resource, boolean given in /hj/var/www/show
"""

text_lower = text.lower()

pattern_str = r"warning.*fopen"
pattern = re.compile(pattern_str, re.IGNORECASE)

match = pattern.search(text_lower)
print(f"Pattern '{pattern_str}': Match = {match}")

if match:
    print(f"Matched: {match.group()}")
else:
    print("No match.")
