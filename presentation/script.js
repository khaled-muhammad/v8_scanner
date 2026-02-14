document.addEventListener('DOMContentLoaded', () => {
    const slides = document.querySelectorAll('.slide');
    const prevBtn = document.getElementById('prev-btn');
    const nextBtn = document.getElementById('next-btn');
    const progressBar = document.getElementById('progress');
    const currentSlideLabel = document.getElementById('current-slide');
    const totalSlidesLabel = document.getElementById('total-slides');

    let currentSlide = 0;
    const totalSlides = slides.length;

    // Set total slides label
    totalSlidesLabel.textContent = totalSlides - 1;

    function updatePresentation() {
        // Update slides visibility
        slides.forEach((slide, index) => {
            slide.classList.remove('active');
            if (index === currentSlide) {
                slide.classList.add('active');

                // Trigger bar chart animations on Results slide (slide 6)
                if (index === 6) {
                    setTimeout(() => {
                        const bars = slide.querySelectorAll('.bar');
                        bars.forEach(bar => {
                            bar.classList.add('animated');
                        });
                    }, 100);
                }
            }
        });

        // Update progress bar
        const progress = (currentSlide / (totalSlides - 1)) * 100;
        if (progressBar) progressBar.style.width = `${progress}%`;

        // Update current slide label
        if (currentSlideLabel) currentSlideLabel.textContent = currentSlide;

        // Button states
        if (prevBtn) {
            prevBtn.disabled = currentSlide === 0;
            prevBtn.style.opacity = currentSlide === 0 ? '0.2' : '1';
        }
        if (nextBtn) {
            nextBtn.disabled = currentSlide === totalSlides - 1;
            nextBtn.style.opacity = currentSlide === totalSlides - 1 ? '0.2' : '1';
        }
    }

    function nextSlide() {
        if (currentSlide < totalSlides - 1) {
            currentSlide++;
            updatePresentation();
        }
    }

    function prevSlide() {
        if (currentSlide > 0) {
            currentSlide--;
            updatePresentation();
        }
    }

    // Event Listeners
    if (nextBtn) nextBtn.addEventListener('click', nextSlide);
    if (prevBtn) prevBtn.addEventListener('click', prevSlide);

    // Keyboard Navigation
    document.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowRight' || e.key === 'ArrowDown' || e.key === ' ') {
            if (e.key === ' ') e.preventDefault();
            nextSlide();
        } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
            prevSlide();
        }
    });

    // Initialize
    updatePresentation();
});
